//go:build go1.25

package webauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
)

// p256Key reads an uncompressed P-256 point as a public key.
func p256Key(raw []byte) (*ecdsa.PublicKey, error) {
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
}
