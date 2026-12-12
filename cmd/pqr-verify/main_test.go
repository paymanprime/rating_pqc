package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/export/pack"
	"github.com/paymanprime/rating_pqc/export/sign"
)

// pySigner signs with ML-DSA-65 through Python's cryptography (OpenSSL), so
// the verifiers are tested against a signature made elsewhere, on any Go.
type pySigner struct {
	t  *testing.T
	pk []byte
}

const pySign = `
import sys
from cryptography.hazmat.primitives.asymmetric import mldsa
k = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(range(32)))
msg = sys.stdin.buffer.read()
sys.stdout.write(k.public_key().public_bytes_raw().hex() + " " + k.sign(msg, b"pqr.example export manifest v1").hex())
`

func python(t *testing.T) string {
	t.Helper()
	skip := t.Skip
	if os.Getenv("PQR_REQUIRE_PYTHON_MLDSA") != "" {
		skip = t.Fatal
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		skip("python3 not installed")
	}
	if err := exec.Command(py, "-I", "-c", "from cryptography.hazmat.primitives.asymmetric import mldsa").Run(); err != nil {
		skip("Python's cryptography has no ML-DSA here")
	}
	return py
}

func (p *pySigner) SignManifest(_ context.Context, msg []byte) (manifest.Signature, error) {
	cmd := exec.Command(python(p.t), "-I", "-c", pySign)
	cmd.Stdin = bytes.NewReader(msg)
	out, err := cmd.Output()
	if err != nil {
		return manifest.Signature{}, err
	}
	f := strings.Fields(string(out))
	p.pk, _ = hex.DecodeString(f[0])
	sig, _ := hex.DecodeString(f[1])
	return manifest.Signature{Alg: sign.Alg, KeyID: sign.KeyID("pqr-export-2027", p.pk), Sig: sig}, nil
}

func keysFile(t *testing.T, dir string, pk []byte) string {
	b, err := sign.Publish([]string{"pqr-export-2027"}, [][]byte{pk})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "export-keys.json")
	os.WriteFile(p, b, 0o600) //nolint:errcheck
	return p
}

// W-09: a pack signed with ML-DSA-65 verifies with both verifiers, and each
// of the six tamper cases is detected by both.
func TestW09Verifiers(t *testing.T) {
	py := python(t)
	dir := t.TempDir()
	files := map[string][]byte{"method/method.pdf": []byte("%PDF-1.7 method"), "triage/triage.csv": []byte("supplier,band\nPayroll <& Co>,C\n"),
		"triage/triage.json": []byte(`{"part":"triage"}`), "mappings/eu-dora.json": []byte(`{}`)}
	s := &pySigner{t: t}
	m := manifest.Manifest{Tenant: "aaaaaaaa-0000-4000-8000-000000000001", AsOf: time.Date(2027, 3, 17, 0, 0, 0, 0, time.UTC),
		Generated: time.Date(2027, 3, 17, 9, 30, 0, 123456789, time.UTC), Method: "1.0.0", Profile: "cnsa-aligned@1.0.0", ProfileHash: "h<&>"}
	signed, err := manifest.SignWith(context.Background(), m, files, s)
	if err != nil {
		t.Fatal(err)
	}
	keys := keysFile(t, dir, s.pk)
	check := func(name string, signed []byte, files map[string][]byte, want int) {
		t.Helper()
		b, err := pack.Bundle(files, signed)
		if err != nil {
			t.Fatal(err)
		}
		zp := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".zip")
		os.WriteFile(zp, b, 0o600) //nolint:errcheck
		out, _ := exec.Command(py, "-I", "../../tools/verify_pack.py", "--keys", keys, zp).CombinedOutput()
		code := 0
		if !strings.HasPrefix(string(out), "OK") {
			code = 1
		}
		if code != want {
			t.Errorf("%s: Python verifier said %s", name, out)
		}
		if sign.Available {
			var o, e bytes.Buffer
			if got := run([]string{"-keys", keys, "-zip", zp}, &o, &e); got != want {
				t.Errorf("%s: Go verifier %d: %s %s", name, got, o.String(), e.String())
			}
		}
	}
	check("valid", signed, files, 0)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	for _, c := range manifest.TamperCases(signed, files, ed) {
		check(c.Name, c.Signed, c.Files, 1)
	}
}

func TestLoadKeys(t *testing.T) {
	pk := bytes.Repeat([]byte{7}, sign.PublicKeySize)
	b, _ := os.ReadFile(keysFile(t, t.TempDir(), pk))
	keys, err := sign.LoadKeys(b)
	if err != nil || len(keys) != 1 {
		t.Fatalf("%v %v", keys, err)
	}
	bad := strings.Replace(string(b), sign.KeyID("pqr-export-2027", pk), "pqr-export-2027:0000000000000000", 1)
	if _, err := sign.LoadKeys([]byte(bad)); err == nil {
		t.Error("a key under another key's identifier was accepted")
	}
	var o, e bytes.Buffer
	if code := run([]string{"-zip", "x"}, &o, &e); code != 2 {
		t.Errorf("usage: %d", code)
	}
}
