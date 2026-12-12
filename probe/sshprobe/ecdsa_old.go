//go:build !go1.25

package sshprobe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
)

// ecdsaKey reads an uncompressed point as a public key on c, or nil. Go 1.25
// and later use ecdsa.ParseUncompressedPublicKey (ecdsa_go125.go).
func ecdsaKey(c elliptic.Curve, q []byte) *ecdsa.PublicKey {
	x, y := elliptic.Unmarshal(c, q)
	if x == nil {
		return nil
	}
	return &ecdsa.PublicKey{Curve: c, X: x, Y: y}
}
