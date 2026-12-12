//go:build !go1.27

package lab

import (
	"crypto"
	"errors"
)

// Before Go 1.27 neither crypto/x509 nor crypto/tls handles ML-DSA, so the
// ML-DSA case (L15, Stage 2 lab configuration 27) is not built.
const mldsaAvailable = false

func newMLDSA65() (crypto.Signer, error) { return nil, errors.New("lab: ML-DSA needs Go 1.27") }
