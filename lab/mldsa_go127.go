//go:build go1.27

package lab

import (
	"crypto"
	"crypto/mldsa"
)

const mldsaAvailable = true

func newMLDSA65() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA65()) }
