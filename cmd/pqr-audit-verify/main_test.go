package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/auditlog"
	"github.com/paymanprime/rating_pqc/export/sign"
)

// TestRun: a clean export with an Ed25519 checkpoint verifies; an edited one
// exits 1; usage errors exit 2. (ML-DSA-65 keys must be in the keys file;
// Ed25519 signatures verify on any Go.)
func TestRun(t *testing.T) {
	dir := t.TempDir()
	tenant := "0000000a-0000-4000-8000-000000000000"
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	mlPK := make([]byte, sign.PublicKeySize) // a placeholder ML-DSA key: the file needs one
	keys, err := sign.PublishWith([]string{"pqr-export-2027"}, [][]byte{mlPK}, []string{"pqr-audit-ed25519-2027"}, []ed25519.PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	var lines bytes.Buffer
	prev := auditlog.Genesis
	var last auditlog.Record
	for i := 1; i <= 5; i++ {
		r := auditlog.Record{Seq: int64(i), At: time.Date(2027, 11, 2, 9, 0, i, 0, time.UTC), Tenant: tenant, Actor: "user:a", Action: "x.update", Object: "o", Detail: "d"}
		r.Prev = prev
		r.Hash = auditlog.HashOf(prev, r)
		prev = r.Hash
		last = r
		b, _ := json.Marshal(map[string]any{"class_uid": 6003, "time": r.At.UnixMilli(), "message": r.Detail,
			"actor": map[string]any{"user": map[string]any{"uid": r.Actor}}, "api": map[string]any{"operation": r.Action},
			"resources": []any{map[string]any{"uid": r.Object}},
			"unmapped": map[string]any{"pqr_audit": map[string]any{"v": auditlog.Version, "seq": r.Seq, "at": r.At.Format(auditlog.TimeFormat),
				"tenant_id": tenant, "supplier_id": nil, "actor": r.Actor, "action": r.Action, "object": r.Object, "detail": r.Detail,
				"prev": hex.EncodeToString(r.Prev), "hash": hex.EncodeToString(r.Hash)}}})
		lines.Write(append(b, '\n'))
	}
	c := auditlog.Checkpoint{Tenant: tenant, Seq: 5, Hash: hex.EncodeToString(last.Hash), SignedAt: time.Date(2027, 11, 2, 10, 0, 0, 0, time.UTC),
		Alg: "Ed25519", KeyID: sign.KeyID("pqr-audit-ed25519-2027", pub)}
	c.Sig = ed25519.Sign(priv, auditlog.CheckpointMessage(c))
	cps, _ := json.Marshal(map[string]any{"checkpoints": []auditlog.Checkpoint{c}})
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	kp, ep, cp := write("keys.json", keys), write("audit.jsonl", lines.Bytes()), write("cps.json", cps)
	var out, errb bytes.Buffer
	if code := run([]string{"-tenant", tenant, "-keys", kp, "-export", ep, "-checkpoints", cp}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "signed through 5") {
		t.Fatalf("clean export: %d %s %s", code, out.String(), errb.String())
	}
	bad := write("bad.jsonl", bytes.Replace(lines.Bytes(), []byte(`"detail":"d"`), []byte(`"detail":"e"`), 1))
	out.Reset()
	if code := run([]string{"-tenant", tenant, "-keys", kp, "-export", bad, "-checkpoints", cp}, &out, &errb); code != 1 {
		t.Errorf("edited export: %d %s", code, out.String())
	}
	if code := run([]string{"-tenant", tenant}, &out, &errb); code != 2 {
		t.Errorf("usage: %d", code)
	}
}
