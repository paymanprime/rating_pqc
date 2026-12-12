//go:build go1.27

package sign

import (
	"crypto/mldsa"

	"github.com/paymanprime/rating_pqc/export/manifest"
)

// Available reports whether this build verifies ML-DSA (Go 1.27 and later).
const Available = true

// Verify checks an ML-DSA-65 signature over msg under manifest.Context.
func Verify(pk, msg, sig []byte) bool { return VerifyContext(pk, manifest.Context, msg, sig) }

// VerifyContext checks an ML-DSA-65 signature over msg under a context
// string (Stage 6: AuditContext for audit checkpoints).
func VerifyContext(pk []byte, context string, msg, sig []byte) bool {
	k, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pk)
	if err != nil {
		return false
	}
	return mldsa.Verify(k, msg, sig, &mldsa.Options{Context: context}) == nil
}
