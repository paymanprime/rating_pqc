//go:build go1.25

package sshprobe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
)

// ecdsaKey reads an uncompressed point as a public key on c, or nil.
func ecdsaKey(c elliptic.Curve, q []byte) *ecdsa.PublicKey {
	k, err := ecdsa.ParseUncompressedPublicKey(c, q)
	if err != nil {
		return nil
	}
	return k
}
