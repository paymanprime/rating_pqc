package manifest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// edSigner stands in for the ML-DSA-65 signer here: Go 1.24 has no crypto/mldsa.
type edSigner struct{ k ed25519.PrivateKey }

func (e edSigner) Alg() string                   { return "Ed25519" }
func (e edSigner) KeyID() string                 { return "test-2027-02" }
func (e edSigner) Sign(m []byte) ([]byte, error) { return ed25519.Sign(e.k, m), nil }

func TestSignAndVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v := func(alg, kid string, msg, sig []byte) bool {
		return alg == "Ed25519" && kid == "test-2027-02" && ed25519.Verify(pub, msg, sig)
	}
	files := map[string][]byte{"pack.pdf": []byte("%PDF-1.7 ..."), "triage.csv": []byte("supplier,class\npayroll,T0\n"), "pack.json": []byte(`{"suppliers":1}`)}
	m := Manifest{Tenant: "bank-a", AsOf: time.Date(2027, 3, 17, 0, 0, 0, 0, time.UTC), Generated: time.Date(2027, 3, 17, 9, 0, 0, 0, time.UTC),
		Method: "1.0.0", Profile: "cnsa-aligned@1.0.0", ProfileHash: "ab12"}
	signed, err := Sign(m, files, edSigner{priv})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(signed, files, "Ed25519", v); err != nil {
		t.Fatalf("valid pack refused: %v", err)
	}
	if _, err := Verify(signed, files, "ML-DSA-65", v); err == nil {
		t.Error("accepted without the required algorithm")
	}
	changed := map[string][]byte{"pack.pdf": files["pack.pdf"], "triage.csv": []byte("supplier,class\npayroll,T4\n"), "pack.json": files["pack.json"]}
	if _, err := Verify(signed, changed, "Ed25519", v); err == nil || !strings.Contains(err.Error(), "triage.csv") {
		t.Errorf("changed file: %v", err)
	}
	extra := map[string][]byte{"pack.pdf": files["pack.pdf"], "triage.csv": files["triage.csv"], "pack.json": files["pack.json"], "note.txt": nil}
	if _, err := Verify(signed, extra, "Ed25519", v); err == nil {
		t.Error("extra file accepted")
	}
	var sd Signed
	json.Unmarshal(signed, &sd)
	sd.Manifest = []byte(strings.Replace(string(sd.Manifest), `bank-a`, `bank-b`, 1))
	forged, _ := json.Marshal(sd)
	if _, err := Verify(forged, files, "Ed25519", v); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("edited manifest: %v", err)
	}
}
