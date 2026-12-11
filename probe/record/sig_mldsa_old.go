//go:build !go1.27

package record

import "fmt"

func verifyMLDSA(any, []byte, []byte) error {
	return fmt.Errorf("%w: ML-DSA needs Go 1.27", ErrUnsupported)
}
