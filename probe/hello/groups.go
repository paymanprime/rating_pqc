// Package hello builds TLS ClientHellos byte by byte and parses the server's
// first flight (ServerHello, HelloRetryRequest or alert). It never completes a
// handshake, so it has no key schedule and decrypts nothing.
package hello

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
)

// Group is a TLS NamedGroup code point.
type Group uint16

const (
	P256               Group = 0x0017
	P384               Group = 0x0018
	P521               Group = 0x0019
	X25519             Group = 0x001D
	FFDHE2048          Group = 0x0100
	FFDHE3072          Group = 0x0101
	MLKEM768           Group = 0x0201
	MLKEM1024          Group = 0x0202
	SecP256r1MLKEM768  Group = 0x11EB
	X25519MLKEM768     Group = 0x11EC
	SecP384r1MLKEM1024 Group = 0x11ED
	X25519Kyber768D00  Group = 0x6399 // pre-standard draft, obsolete
)

// Sizes gives the client and server key_share lengths in bytes (RFC 10024 for
// the hybrids; FIPS 203 and the point encodings for the rest).
// Known lists every group the codec can name, in code point order. A group
// added here must also get a level in every scoring profile (score's
// TestProfileCoversEveryName).
var Known = []Group{P256, P384, P521, X25519, FFDHE2048, FFDHE3072, MLKEM768, MLKEM1024,
	SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024, X25519Kyber768D00}

var Sizes = map[Group][2]int{
	P256: {65, 65}, P384: {97, 97}, P521: {133, 133}, X25519: {32, 32},
	FFDHE2048: {256, 256}, FFDHE3072: {384, 384},
	MLKEM768: {1184, 1088}, MLKEM1024: {1568, 1568},
	SecP256r1MLKEM768: {1249, 1153}, X25519MLKEM768: {1216, 1120},
	SecP384r1MLKEM1024: {1665, 1665}, X25519Kyber768D00: {1216, 1120},
}

func (g Group) String() string {
	names := map[Group]string{P256: "P-256", P384: "P-384", P521: "P-521", X25519: "X25519",
		FFDHE2048: "ffdhe2048", FFDHE3072: "ffdhe3072", MLKEM768: "MLKEM768", MLKEM1024: "MLKEM1024",
		SecP256r1MLKEM768: "SecP256r1MLKEM768", X25519MLKEM768: "X25519MLKEM768",
		SecP384r1MLKEM1024: "SecP384r1MLKEM1024", X25519Kyber768D00: "X25519Kyber768Draft00"}
	if n, ok := names[g]; ok {
		return n
	}
	return fmt.Sprintf("0x%04X", uint16(g))
}

// Share makes a real client key share for g. Servers check ML-KEM encapsulation
// keys (RFC 10024 requires it), so a share must be well formed even though the
// codec never uses the private part. Finite-field shares are not generated: P2
// reaches those groups through a HelloRetryRequest instead.
func Share(g Group) ([]byte, error) {
	ec := func(c ecdh.Curve) ([]byte, error) {
		k, err := c.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return k.PublicKey().Bytes(), nil
	}
	ek768 := func() ([]byte, error) {
		k, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		return k.EncapsulationKey().Bytes(), nil
	}
	cat := func(a, b func() ([]byte, error)) ([]byte, error) {
		x, err := a()
		if err != nil {
			return nil, err
		}
		y, err := b()
		if err != nil {
			return nil, err
		}
		return append(x, y...), nil
	}
	x25519 := func() ([]byte, error) { return ec(ecdh.X25519()) }
	p256 := func() ([]byte, error) { return ec(ecdh.P256()) }
	p384 := func() ([]byte, error) { return ec(ecdh.P384()) }
	switch g {
	case X25519:
		return x25519()
	case P256:
		return p256()
	case P384:
		return p384()
	case P521:
		return ec(ecdh.P521())
	case MLKEM768:
		return ek768()
	case MLKEM1024:
		k, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		return k.EncapsulationKey().Bytes(), nil
	case X25519MLKEM768: // ML-KEM part first, for historical reasons (RFC 10024)
		return cat(ek768, x25519)
	case SecP256r1MLKEM768: // ECDH part first
		return cat(p256, ek768)
	case SecP384r1MLKEM1024:
		return cat(p384, func() ([]byte, error) {
			k, err := mlkem.GenerateKey1024()
			if err != nil {
				return nil, err
			}
			return k.EncapsulationKey().Bytes(), nil
		})
	case X25519Kyber768D00: // X25519 first in the draft; an ML-KEM key has Kyber's encoding
		return cat(x25519, ek768)
	}
	return nil, errors.New("hello: no share generator for " + g.String())
}
