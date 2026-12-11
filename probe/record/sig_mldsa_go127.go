//go:build go1.27

package record

import (
	"crypto/mldsa"
	"errors"
)

// verifyMLDSA checks a pure ML-DSA signature with an empty context, as TLS 1.3 uses.
func verifyMLDSA(pub any, content, sig []byte) error {
	k, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return errors.New("scheme and key type differ")
	}
	return mldsa.Verify(k, content, sig, nil)
}
