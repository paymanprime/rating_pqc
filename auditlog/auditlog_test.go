package auditlog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const tenant = "0000000a-0000-0000-0000-000000000000"

// line renders a record the way audit.export does (the fields the verifier reads).
func line(r Record) string {
	var sup any
	if r.Supplier != "" {
		sup = r.Supplier
	}
	b, _ := json.Marshal(map[string]any{"class_uid": 6003, "time": r.At.UnixMilli(), "message": r.Detail,
		"actor": map[string]any{"user": map[string]any{"uid": r.Actor}}, "api": map[string]any{"operation": r.Action},
		"resources": []any{map[string]any{"uid": r.Object}},
		"unmapped": map[string]any{"pqr_audit": map[string]any{"v": Version, "seq": r.Seq, "at": r.At.UTC().Format(TimeFormat),
			"tenant_id": r.Tenant, "supplier_id": sup, "actor": r.Actor, "action": r.Action, "object": r.Object, "detail": r.Detail,
			"prev": hex.EncodeToString(r.Prev), "hash": hex.EncodeToString(r.Hash)}}})
	return string(b)
}

func chain(n int) []Record {
	prev := Genesis
	t := time.Date(2027, 11, 2, 9, 0, 0, 123456000, time.UTC)
	var rs []Record
	for i := 1; i <= n; i++ {
		r := Record{Seq: int64(i), At: t.Add(time.Duration(i) * time.Second), Tenant: tenant, Actor: "ana@bank.example",
			Action: "evidence.read", Object: "evidence/" + string(rune('a'+i%26)), Detail: "reason " + string(rune('a'+i%26))}
		if i%3 == 0 {
			r.Supplier = "5ee5ee5e-0000-0000-0000-000000000001"
		}
		r.Prev = prev
		r.Hash = HashOf(prev, r)
		prev = r.Hash
		rs = append(rs, r)
	}
	return rs
}

func render(rs []Record) string {
	var b strings.Builder
	for _, r := range rs {
		b.WriteString(line(r) + "\n")
	}
	return b.String()
}

type key struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newKey() key { p, s, _ := ed25519.GenerateKey(rand.Reader); return key{p, s} }

func (k key) sign(t string, seq int64, h string, at time.Time) Checkpoint {
	c := Checkpoint{Tenant: t, Seq: seq, Hash: h, SignedAt: at, Alg: "Ed25519", KeyID: "audit-2027-10"}
	c.Sig = ed25519.Sign(k.priv, CheckpointMessage(c))
	return c
}

func (k key) verifier() Verifier {
	return func(alg, kid string, msg, sig []byte) bool {
		return alg == "Ed25519" && kid == "audit-2027-10" && ed25519.Verify(k.pub, msg, sig)
	}
}

func TestCanonicalFieldsCannotShift(t *testing.T) {
	a := Record{Seq: 1, Tenant: tenant, Actor: "a;b", Action: "c"}
	b := Record{Seq: 1, Tenant: tenant, Actor: "a", Action: "b;c"}
	if bytes.Equal(Canon(a), Canon(b)) {
		t.Fatal("moving a separator between fields gives the same bytes")
	}
}

func TestTamper(t *testing.T) {
	k := newKey()
	rs := chain(200)
	cps := []Checkpoint{k.sign(tenant, 100, hex.EncodeToString(rs[99].Hash), rs[99].At), k.sign(tenant, 190, hex.EncodeToString(rs[189].Hash), rs[189].At)}
	good := render(rs)
	rep, err := Verify(strings.NewReader(good), tenant, Anchor{0, Genesis}, cps, k.verifier())
	if err != nil || rep.Records != 200 || rep.SignedThrough != 190 || rep.Unsigned != 10 {
		t.Fatalf("clean export: %+v %v", rep, err)
	}
	lines := strings.Split(strings.TrimSpace(good), "\n")
	edit := func(f func([]string) []string) string { return strings.Join(f(append([]string(nil), lines...)), "\n") }
	// A rewrite that recomputes every later hash is consistent, so only the checkpoint catches it.
	rewritten := append([]Record(nil), rs...)
	rewritten[49].Object = "evidence/never-happened"
	for i := 49; i < len(rewritten); i++ {
		if i > 0 {
			rewritten[i].Prev = rewritten[i-1].Hash
		}
		rewritten[i].Hash = HashOf(rewritten[i].Prev, rewritten[i])
	}
	forged := k.sign(tenant, 100, hex.EncodeToString(rs[99].Hash), rs[99].At)
	forged.Sig[0] ^= 1
	other := newKey()
	cases := []struct{ name, export, want string }{
		{"object edited", edit(func(l []string) []string {
			l[49] = strings.ReplaceAll(l[49], `"evidence/`, `"evidencE/`) // in the chained record and in the SIEM's field
			return l
		}), "hash does not match"},
		{"record deleted", edit(func(l []string) []string { return append(l[:120], l[121:]...) }), "missing or out of order"},
		{"two records swapped", edit(func(l []string) []string { l[10], l[11] = l[11], l[10]; return l }), "missing or out of order"},
		{"SIEM field edited", edit(func(l []string) []string {
			l[5] = strings.Replace(l[5], `"api":{"operation":"evidence.read"}`, `"api":{"operation":"login"}`, 1)
			return l
		}), "OCSF fields disagree"},
		{"SIEM message edited", edit(func(l []string) []string {
			l[6] = strings.Replace(l[6], `"message":"reason`, `"message":"Reason`, 1)
			return l
		}), "OCSF fields disagree"},
		{"SIEM resource edited", edit(func(l []string) []string {
			l[8] = strings.Replace(l[8], `"resources":[{"uid":"evidence/`, `"resources":[{"uid":"Evidence/`, 1)
			return l
		}), "OCSF fields disagree"},
		{"detail edited in both places", edit(func(l []string) []string {
			l[9] = strings.ReplaceAll(l[9], `reason `, `REASON `)
			return l
		}), "hash does not match"},
		{"record of another tenant spliced in", edit(func(l []string) []string {
			l[7] = strings.ReplaceAll(l[7], tenant, "0000000b-0000-0000-0000-000000000000")
			return l
		}), "another tenant"},
		{"rewrite with every later hash recomputed", render(rewritten), "history was rewritten"},
	}
	for _, c := range cases {
		_, err := Verify(strings.NewReader(c.export), tenant, Anchor{0, Genesis}, cps, k.verifier())
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v", c.name, err)
		} else {
			t.Logf("%-42s rejected: %v", c.name, err)
		}
	}
	for name, cp := range map[string][]Checkpoint{"corrupted signature": {forged}, "checkpoint signed by another key": {other.sign(tenant, 100, hex.EncodeToString(rs[99].Hash), rs[99].At)}} {
		if _, err := Verify(strings.NewReader(good), tenant, Anchor{0, Genesis}, cp, k.verifier()); err == nil {
			t.Errorf("%s accepted", name)
		} else {
			t.Logf("%-42s rejected: %v", name, err)
		}
	}
	// Truncating the tail after the last checkpoint cannot be detected from the export alone.
	rep, err = Verify(strings.NewReader(edit(func(l []string) []string { return l[:195] })), tenant, Anchor{0, Genesis}, cps, k.verifier())
	t.Logf("%-42s accepted: %d records, %d unsigned (the limit the hourly checkpoint bounds)", "tail after the last checkpoint cut", rep.Records, rep.Unsigned)
	if err != nil {
		t.Error(err)
	}
}

// TestCheckpointMessage: the signing service signs only a canonical
// checkpoint message, which parses back to what was signed.
func TestCheckpointMessage(t *testing.T) {
	c := Checkpoint{Tenant: tenant, Seq: 42, Hash: strings.Repeat("ab", 32), SignedAt: time.Date(2027, 11, 2, 10, 0, 0, 1000, time.UTC)}
	m := CheckpointMessage(c)
	got, err := ParseCheckpointMessage(m)
	if err != nil || got.Tenant != c.Tenant || got.Seq != 42 || got.Hash != c.Hash || !got.SignedAt.Equal(c.SignedAt) {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range []string{"", "{}", string(m) + "x", strings.Replace(string(m), "2:42;", "3:042;", 1),
		strings.Replace(string(m), "22:pqr-audit-checkpoint/1;", "22:pqr-audit-checkpoint/2;", 1), string(m[:len(m)-1])} {
		if _, err := ParseCheckpointMessage([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
