package denylist

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/optout"
)

type keySigner struct{ k *ecdsa.PrivateKey }

func (s keySigner) SignDigest(_ context.Context, d []byte) ([]byte, error) {
	return ecdsa.SignASN1(rand.Reader, s.k, d)
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func req(ref, typ, scope string) optout.Request {
	return optout.Request{Ref: ref, ScopeType: typ, Scope: scope, Email: "Owner@Example.org", ReceivedAt: time.Now()}
}

var t0 = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

func signedBytes(t testing.TB, l *List, k *ecdsa.PrivateKey) []byte {
	s, err := Sign(context.Background(), l, keySigner{k}, "alias/denylist-signing")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(s)
	return b
}

func TestCanonicalForm(t *testing.T) {
	l := &List{Serial: 7, IssuedAt: t0.Add(123 * time.Millisecond), Entries: []Entry{
		{Type: "prefix", Value: "203.0.113.0/24", Added: t0},
		{Type: "domain", Value: "example.org", Added: t0, Ref: "OPT-AAAAAAAAAA"},
	}}
	b, err := l.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"entries":[{"added":"2026-12-14T10:00:00Z","ref":"OPT-AAAAAAAAAA","type":"domain","value":"example.org","verified":false},{"added":"2026-12-14T10:00:00Z","type":"prefix","value":"203.0.113.0/24","verified":false}],"issued_at":"2026-12-14T10:00:00Z","serial":7}`
	if string(b) != want {
		t.Fatalf("canonical form\n got %s\nwant %s", b, want)
	}
}

func TestOptOutEndToEnd(t *testing.T) {
	k := newKey(t)
	// The publisher applies a domain and a prefix request at once, holds a public
	// suffix and a /8, and rejects nonsense.
	next, out := Apply(nil, []optout.Request{
		req("OPT-AAAAAAAAA1", optout.Domain, "Opted-Out.Example.ORG."),
		req("OPT-AAAAAAAAA2", optout.Prefix, "198.51.100.7/24"),
		req("OPT-AAAAAAAAA3", optout.Domain, "co.uk"),
		req("OPT-AAAAAAAAA4", optout.Prefix, "8.0.0.0/8"),
		req("OPT-AAAAAAAAA5", optout.Host, "not a host"),
	}, t0)
	if len(out.Applied) != 2 || len(out.Held) != 2 || len(out.Rejected) != 1 || next.Serial != 1 {
		t.Fatalf("outcome %+v serial %d", out, next.Serial)
	}
	g := NewGuard(&k.PublicKey)
	// Before any list arrives the guard refuses everything.
	if err := g.CheckName("www.example.com", t0); !errors.Is(err, ErrNoCurrentList) {
		t.Fatalf("no list: %v", err)
	}
	if err := g.Update(signedBytes(t, next, k), t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	now := t0.Add(2 * time.Minute)
	for _, n := range []string{"opted-out.example.org", "www.opted-out.example.org", "A.B.Opted-Out.Example.Org."} {
		if err := g.CheckName(n, now); !errors.Is(err, ErrOptedOut) {
			t.Errorf("%s: %v", n, err)
		}
	}
	if err := g.CheckName("example.org", now); err != nil {
		t.Errorf("parent of an opted-out domain refused: %v", err)
	}
	// 198.51.100.0/24 is documentation space, refused by the address guard anyway;
	// the error must still say it is an opt-out.
	if err := g.CheckAddr(netip.MustParseAddr("198.51.100.9"), now); !errors.Is(err, ErrOptedOut) {
		t.Errorf("prefix: %v", err)
	}
	if err := g.CheckAddr(netip.MustParseAddr("10.0.0.1"), now); err == nil {
		t.Error("private address allowed")
	}
	if err := g.CheckAddr(netip.MustParseAddr("8.8.8.8"), now); err != nil {
		t.Errorf("public address refused: %v", err)
	}
	// Fail closed: 24 hours after issue, nothing may be probed.
	if err := g.CheckAddr(netip.MustParseAddr("8.8.8.8"), t0.Add(24*time.Hour+time.Second)); !errors.Is(err, ErrNoCurrentList) {
		t.Errorf("stale list: %v", err)
	}
}

func TestAcceptRejects(t *testing.T) {
	k, other := newKey(t), newKey(t)
	l2, _ := Apply(&List{Serial: 1, IssuedAt: t0}, []optout.Request{req("OPT-AAAAAAAAA1", optout.Host, "a.example.com")}, t0)
	good := signedBytes(t, l2, k)
	g := NewGuard(&k.PublicKey)
	if err := g.Update(good, t0); err != nil {
		t.Fatal(err)
	}

	var s Signed
	_ = json.Unmarshal(good, &s)
	tampered := s
	tampered.List = []byte(strings.Replace(string(s.List), "a.example.com", "b.example.com", 1))
	cases := map[string]struct {
		raw, sig []byte
		pub      *ecdsa.PublicKey
		last     uint64
		now      time.Time
		want     error
	}{
		"tampered":   {tampered.List, s.Signature, &k.PublicKey, 0, t0, ErrSignature},
		"wrong key":  {s.List, s.Signature, &other.PublicKey, 0, t0, ErrSignature},
		"rollback":   {s.List, s.Signature, &k.PublicKey, 3, t0, ErrRollback},
		"stale":      {s.List, s.Signature, &k.PublicKey, 0, t0.Add(25 * time.Hour), ErrStale},
		"future":     {s.List, s.Signature, &k.PublicKey, 0, t0.Add(-time.Hour), ErrFuture},
		"no key":     {s.List, s.Signature, nil, 0, t0, ErrSignature},
		"empty sig":  {s.List, nil, &k.PublicKey, 0, t0, ErrSignature},
		"same again": {s.List, s.Signature, &k.PublicKey, 2, t0, nil},
	}
	for name, c := range cases {
		_, err := Accept(c.raw, c.sig, c.pub, c.last, c.now)
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	// A rejected update leaves the last good list in force.
	bad, _ := json.Marshal(tampered)
	if err := g.Update(bad, t0.Add(time.Minute)); err == nil {
		t.Fatal("tampered list accepted")
	}
	if st := g.Status(t0.Add(time.Minute)); st.Serial != 2 || !st.MayProbe || st.LastError == "" {
		t.Errorf("status after rejected update: %+v", st)
	}
	// An older list signed with the right key is a rollback.
	old := signedBytes(t, &List{Serial: 1, IssuedAt: t0.Add(time.Minute)}, k)
	if err := g.Update(old, t0.Add(2*time.Minute)); !errors.Is(err, ErrRollback) {
		t.Errorf("rollback: %v", err)
	}
	// A signed but non-canonical list is refused.
	nc := []byte(`{"serial":9, "issued_at":"2026-12-14T10:00:00Z","entries":[]}`)
	d := sha384(nc)
	sig, _ := ecdsa.SignASN1(rand.Reader, k, d)
	if _, err := Accept(nc, sig, &k.PublicKey, 0, t0); err == nil || !strings.Contains(err.Error(), "canonical") {
		t.Errorf("non-canonical: %v", err)
	}
}

func TestRemoveAndAdd(t *testing.T) {
	l, _ := Apply(nil, []optout.Request{req("OPT-AAAAAAAAA1", optout.Domain, "example.net")}, t0)
	if _, _, err := Remove(l, "domain", "example.net", "", "M", t0); err == nil {
		t.Error("removal without a reason allowed")
	}
	n, rec, err := Remove(l, "domain", "example.net", "requester withdrew", "M", t0.Add(time.Hour))
	if err != nil || len(n.Entries) != 0 || rec.Serial != 2 || rec.Entry.Ref != "OPT-AAAAAAAAA1" {
		t.Fatalf("remove: %v %+v", err, rec)
	}
	n2, err := Add(n, optout.Prefix, "::ffff:192.0.2.0/120", "complaint-17", true, t0.Add(2*time.Hour))
	if err != nil || n2.Entries[0].Value != "192.0.2.0/24" || !n2.Entries[0].Verified || n2.Serial != 3 {
		t.Fatalf("add: %v %+v", err, n2)
	}
	if _, err := Add(n2, optout.Prefix, "192.0.2.0/24", "x", true, t0); err == nil {
		t.Error("duplicate add allowed")
	}
}

func FuzzAccept(f *testing.F) {
	k := newKey(f)
	l, _ := Apply(nil, []optout.Request{req("OPT-AAAAAAAAA1", optout.Domain, "example.net")}, t0)
	s, _ := Sign(context.Background(), l, keySigner{k}, "")
	f.Add(s.List, s.Signature)
	f.Fuzz(func(t *testing.T, raw, sig []byte) {
		if l, err := Accept(raw, sig, &k.PublicKey, 0, t0); err == nil && l == nil {
			t.Fatal("nil list without error")
		}
	})
}

func sha384(b []byte) []byte {
	d := sha512.Sum384(b)
	return d[:]
}
