//go:build !go1.25

package webauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
)

// p256Key reads an uncompressed P-256 point as a public key. Go 1.25 and
// later use ecdsa.ParseUncompressedPublicKey (ecdsa_go125.go).
func p256Key(raw []byte) (*ecdsa.PublicKey, error) {
	x, y := elliptic.Unmarshal(elliptic.P256(), raw)
	if x == nil {
		return nil, errors.New("not a point on P-256")
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
}
