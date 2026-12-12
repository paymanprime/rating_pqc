package dnskey

import (
	"fmt"
	"math/big"

	"github.com/paymanprime/rating_pqc/score"
)

// rsaBits reads an RSA public key in DNSKEY form (RFC 3110): an exponent
// length of one byte, or a zero byte and two length bytes, the exponent, then
// the modulus. It returns the modulus size in bits.
func rsaBits(pub []byte) (int, error) {
	if len(pub) < 1 {
		return 0, ErrFormat
	}
	el, off := int(pub[0]), 1
	if el == 0 {
		if len(pub) < 3 {
			return 0, ErrFormat
		}
		el, off = int(pub[1])<<8|int(pub[2]), 3
	}
	if el == 0 || off+el >= len(pub) {
		return 0, ErrFormat
	}
	return new(big.Int).SetBytes(pub[off+el:]).BitLen(), nil
}

// keyLen is the public-key length each fixed-size algorithm requires
// (RFC 6605, RFC 8080).
var keyLen = map[uint8]int{13: 64, 14: 96, 15: 32, 16: 57}

// ProfileKey maps a DNSKEY to the scoring profile's terms (Stage 5 plan,
// "DNSSEC"). Algorithms 1, 5 and 7 sign with MD5 or SHA-1 and are marked so
// (level 0 in every profile). An algorithm the profile has no term for, such
// as an experimental post-quantum code point, is returned as an error and
// reported, not scored.
func ProfileKey(k Key) (score.Key, error) {
	if n, ok := keyLen[k.Algorithm]; ok && len(k.Public) != n {
		return score.Key{}, fmt.Errorf("algorithm %d: public key of %d bytes, want %d", k.Algorithm, len(k.Public), n)
	}
	switch k.Algorithm {
	case 1, 5, 7, 8, 10:
		bits, err := rsaBits(k.Public)
		if err != nil {
			return score.Key{}, fmt.Errorf("algorithm %d: %w", k.Algorithm, err)
		}
		return score.Key{Alg: "rsa", Bits: bits, SHA1: k.Algorithm == 1 || k.Algorithm == 5 || k.Algorithm == 7}, nil
	case 3, 6:
		return score.Key{Alg: "dsa", SHA1: true}, nil
	case 13:
		return score.Key{Alg: "ecdsa", Param: "P-256"}, nil
	case 14:
		return score.Key{Alg: "ecdsa", Param: "P-384"}, nil
	case 15:
		return score.Key{Alg: "ed25519"}, nil
	case 16:
		return score.Key{Alg: "ed448"}, nil
	}
	return score.Key{}, fmt.Errorf("DNSSEC algorithm %d has no term in the profile", k.Algorithm)
}

// Notes on a zone that yields no asset.
const (
	NoteIsland   = "DNSSECISLAND: answer not validated by the resolver"
	NoteUnsigned = "DNSSECUNSIGNED: the zone has no DNSKEY"
	NoteNoKey    = "no zone key the profile can score"
)

// Asset turns a lookup into a method 1.1 asset. Only a zone the resolver
// validated counts: a signed zone without a chain of trust (no DS in the
// parent) protects nobody and is reported as an island instead. Every key
// with the Zone Key flag can sign, so every one is listed. A zone's role
// weight is fixed (0.3), so it is never capped as discovered.
func Asset(r *Result, id string, omega float64) (*score.Asset, []string) {
	if len(r.Keys) == 0 {
		return nil, []string{NoteUnsigned}
	}
	if !r.Validated {
		return nil, []string{NoteIsland}
	}
	var notes []string
	a := &score.Asset{ID: id, Kind: score.AssetDNSSEC, Omega: omega, Declared: true}
	for _, k := range r.Keys {
		if k.Flags&0x0100 == 0 {
			continue // not a zone key
		}
		pk, err := ProfileKey(k)
		if err != nil {
			notes = append(notes, err.Error())
			continue
		}
		a.Keys = append(a.Keys, pk)
	}
	if len(a.Keys) == 0 {
		return nil, append(notes, NoteNoKey)
	}
	return a, notes
}
