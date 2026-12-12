package hello

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"fmt"
)

// KeyPair is a client key share whose private part is kept, so that a client
// that completes the key exchange (the Stage 4 evidence container) can derive
// the shared secret. Layouts and secret order follow RFC 10024 (X25519MLKEM768: ML-KEM
// first) and the NIST-curve hybrids' ECDH-first layout.
type KeyPair struct {
	Group  Group
	Public []byte
	ec     *ecdh.PrivateKey
	k768   *mlkem.DecapsulationKey768
	k1024  *mlkem.DecapsulationKey1024
}

func curveOf(g Group) ecdh.Curve {
	switch g {
	case X25519, X25519MLKEM768:
		return ecdh.X25519()
	case P256, SecP256r1MLKEM768:
		return ecdh.P256()
	case P384, SecP384r1MLKEM1024:
		return ecdh.P384()
	case P521:
		return ecdh.P521()
	}
	return nil
}

// NewKeyPair generates a key share for g and keeps its private part.
func NewKeyPair(g Group) (*KeyPair, error) {
	kp := &KeyPair{Group: g}
	if c := curveOf(g); c != nil {
		k, err := c.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		kp.ec = k
	}
	var err error
	switch g {
	case X25519MLKEM768, SecP256r1MLKEM768, MLKEM768:
		if kp.k768, err = mlkem.GenerateKey768(); err != nil {
			return nil, err
		}
	case SecP384r1MLKEM1024, MLKEM1024:
		if kp.k1024, err = mlkem.GenerateKey1024(); err != nil {
			return nil, err
		}
	}
	switch g {
	case X25519, P256, P384, P521:
		kp.Public = kp.ec.PublicKey().Bytes()
	case MLKEM768:
		kp.Public = kp.k768.EncapsulationKey().Bytes()
	case MLKEM1024:
		kp.Public = kp.k1024.EncapsulationKey().Bytes()
	case X25519MLKEM768: // ML-KEM first
		kp.Public = append(kp.k768.EncapsulationKey().Bytes(), kp.ec.PublicKey().Bytes()...)
	case SecP256r1MLKEM768: // ECDH first
		kp.Public = append(kp.ec.PublicKey().Bytes(), kp.k768.EncapsulationKey().Bytes()...)
	case SecP384r1MLKEM1024:
		kp.Public = append(kp.ec.PublicKey().Bytes(), kp.k1024.EncapsulationKey().Bytes()...)
	default:
		return nil, fmt.Errorf("hello: no key pair for %v", g)
	}
	return kp, nil
}

// Shared derives the shared secret from the server's key share.
func (kp *KeyPair) Shared(server []byte) ([]byte, error) {
	if want := Sizes[kp.Group][1]; len(server) != want {
		return nil, fmt.Errorf("hello: server share for %v is %d bytes, want %d", kp.Group, len(server), want)
	}
	ecdhPart := func(pub []byte) ([]byte, error) {
		p, err := kp.ec.Curve().NewPublicKey(pub)
		if err != nil {
			return nil, err
		}
		return kp.ec.ECDH(p)
	}
	switch kp.Group {
	case X25519, P256, P384, P521:
		return ecdhPart(server)
	case MLKEM768:
		return kp.k768.Decapsulate(server)
	case MLKEM1024:
		return kp.k1024.Decapsulate(server)
	case X25519MLKEM768: // ciphertext then X25519 share; ML-KEM secret first
		ss, err := kp.k768.Decapsulate(server[:1088])
		if err != nil {
			return nil, err
		}
		e, err := ecdhPart(server[1088:])
		if err != nil {
			return nil, err
		}
		return append(ss, e...), nil
	case SecP256r1MLKEM768: // P-256 share then ciphertext; ECDH secret first
		e, err := ecdhPart(server[:65])
		if err != nil {
			return nil, err
		}
		ss, err := kp.k768.Decapsulate(server[65:])
		if err != nil {
			return nil, err
		}
		return append(e, ss...), nil
	case SecP384r1MLKEM1024:
		e, err := ecdhPart(server[:97])
		if err != nil {
			return nil, err
		}
		ss, err := kp.k1024.Decapsulate(server[97:])
		if err != nil {
			return nil, err
		}
		return append(e, ss...), nil
	}
	return nil, fmt.Errorf("hello: no shared secret for %v", kp.Group)
}
