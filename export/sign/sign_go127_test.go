//go:build go1.27

package sign

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"strings"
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

// TestAuditCheckpointContext (Stage 6): the same KMS key signs an audit
// checkpoint under the audit context; the published keys file carries the
// key under that context and the Ed25519 key beside it; the audit verifier
// accepts both signatures, and a signature under the manifest context does
// not pass as a checkpoint's, nor the reverse.
func TestAuditCheckpointContext(t *testing.T) {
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
	msg := []byte("22:pqr-audit-checkpoint/1;36:0000000a-0000-4000-8000-000000000000;1:7;64:" + strings.Repeat("ab", 32) + ";27:2027-11-02T10:00:00.000000Z;")
	ctx := context.Background()
	audit, err := k.SignContext(ctx, AuditContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	asManifest, err := k.SignManifest(ctx, msg)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	file, err := PublishWith([]string{"pqr-export-2027"}, [][]byte{pk}, []string{"pqr-audit-ed25519-2027"}, []ed25519.PublicKey{edPub})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := LoadAuditKeys(file)
	if err != nil || len(keys) != 2 {
		t.Fatalf("audit keys: %v %v", keys, err)
	}
	v := AuditVerifier(keys)
	if !v(Alg, audit.KeyID, msg, audit.Sig) {
		t.Error("the checkpoint's ML-DSA-65 signature does not verify")
	}
	if v(Alg, asManifest.KeyID, msg, asManifest.Sig) {
		t.Error("a signature under the manifest context passed as a checkpoint's")
	}
	if Verify(pk, msg, audit.Sig) {
		t.Error("a checkpoint signature passed as a manifest's")
	}
	edSig := ed25519.Sign(edPriv, msg)
	if !v("Ed25519", KeyID("pqr-audit-ed25519-2027", edPub), msg, edSig) {
		t.Error("the Ed25519 signature does not verify")
	}
	if v("Ed25519", audit.KeyID, msg, edSig) {
		t.Error("an Ed25519 signature verified under the ML-DSA key's identifier")
	}
	// The manifest verifier still finds only manifest-context keys.
	if mk, err := LoadKeys(file); err != nil || len(mk) != 1 {
		t.Errorf("manifest keys: %v %v", mk, err)
	}
}
