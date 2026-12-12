//go:build !go1.27

package sign

// Available reports whether this build verifies ML-DSA (Go 1.27 and later).
const Available = false

// Verify needs crypto/mldsa (Go 1.27); before it, nothing verifies.
func Verify(pk, msg, sig []byte) bool { return false }

// VerifyContext needs crypto/mldsa too.
func VerifyContext(pk []byte, context string, msg, sig []byte) bool { return false }
