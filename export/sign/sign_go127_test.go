//go:build go1.27

package sign

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/export/manifest"
)

// TestKMSSignerWithMLDSA: a fake KMS signs our mu with a real ML-DSA-65 key
// (crypto.MLDSAMu: the message is a pre-hashed mu); crypto/mldsa's Verify,
// given the message and the context, accepts it. So our mu is FIPS 204's,
// and KMS's EXTERNAL_MU signature is a pure ML-DSA signature under our
// context. The six tamper cases of W-09 then run on the real algorithm.
func TestKMSSignerWithMLDSA(t *testing.T) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	k := &KMS{C: fakeKMS(t, pk, func(mu []byte) []byte {
		sig, err := sk.Sign(rand.Reader, mu, crypto.MLDSAMu)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}), Key: "alias/export-signing", Label: "pqr-export-2027"}
	files := map[string][]byte{"triage.csv": []byte("supplier,class\n"), "triage.json": []byte(`{}`), "triage.pdf": []byte("%PDF-1.7")}
	m := manifest.Manifest{Tenant: "bank-a", AsOf: time.Date(2027, 3, 17, 0, 0, 0, 0, time.UTC), Method: "1.0.0", Profile: "cnsa-aligned@1.0.0", ProfileHash: "h"}
	signed, err := manifest.SignWith(context.Background(), m, files, k)
	if err != nil {
		t.Fatal(err)
	}
	pkID := KeyID("pqr-export-2027", pk)
	v := Verifier(map[string][]byte{pkID: pk})
	if _, err := manifest.Verify(signed, files, Alg, v); err != nil {
		t.Fatalf("valid pack refused: %v", err)
	}
	// A signature without our context does not verify under it.
	c, _ := manifest.Canonical(m)
	plain, _ := sk.Sign(rand.Reader, c, nil)
	if Verify(pk, c, plain) {
		t.Error("a signature with an empty context verified under ours")
	}
	// W-09's tamper cases, on ML-DSA-65.
	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	for _, tc := range manifest.TamperCases(signed, files, edk) {
		if _, err := manifest.Verify(tc.Signed, tc.Files, Alg, v); err == nil {
			t.Errorf("%s: accepted", tc.Name)
		}
	}
}

// The OpenSSL vector's signature verifies with crypto/mldsa under our context.
func TestOpenSSLVectorVerifies(t *testing.T) {
	v, pk, _, sig := loadVector(t)
	if !Verify(pk, []byte(v.Message), sig) {
		t.Fatal("OpenSSL's ML-DSA-65 signature over mu does not verify under the context")
	}
	if Verify(pk, []byte(v.Message+" "), sig) {
		t.Fatal("verified another message")
	}
}
