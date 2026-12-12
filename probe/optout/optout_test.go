package optout

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeScope(t *testing.T) {
	ok := map[[2]string]string{
		{Host, "WWW.Example.COM."}:          "www.example.com",
		{Domain, "example.co.uk"}:           "example.co.uk",
		{Domain, "xn--bcher-kva.example"}:   "xn--bcher-kva.example",
		{Prefix, "203.0.113.77/24"}:         "203.0.113.0/24",
		{Prefix, "203.0.113.77"}:            "203.0.113.77/32",
		{Prefix, "2001:db8:1234::/48"}:      "2001:db8:1234::/48",
		{Prefix, "::ffff:198.51.100.0/120"}: "198.51.100.0/24",
	}
	for in, want := range ok {
		got, err := NormalizeScope(in[0], in[1])
		if err != nil || got != want {
			t.Errorf("%v: %q, %v; want %q", in, got, err, want)
		}
	}
	broad := [][2]string{{Domain, "co.uk"}, {Domain, "s3.amazonaws.com"}, {Prefix, "8.0.0.0/8"}, {Prefix, "0.0.0.0/0"}, {Prefix, "2001::/16"}}
	for _, in := range broad {
		if _, err := NormalizeScope(in[0], in[1]); !errors.Is(err, ErrTooBroad) {
			t.Errorf("%v: %v, want too broad", in, err)
		}
	}
	bad := [][2]string{{Host, ""}, {Domain, "com"}, {Host, "localhost"}, {Host, "a..b"}, {Host, "-a.com"}, {Host, "bücher.example"}, {Host, "10.0.0.1"},
		{Host, "a.123"}, {Host, strings.Repeat("a", 64) + ".com"}, {Prefix, "nonsense"}, {Prefix, "fe80::1%eth0"}, {"url", "x"}}
	for _, in := range bad {
		if _, err := NormalizeScope(in[0], in[1]); !errors.Is(err, ErrInvalid) {
			t.Errorf("%v: %v, want invalid", in, err)
		}
	}
}

func TestValidate(t *testing.T) {
	r := Request{Ref: NewRef(), ScopeType: Domain, Scope: "Example.ORG", Email: " Person <Owner@Example.ORG> ", Note: "stop\x00please\x1b"}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if r.Scope != "example.org" || r.Email != "owner@example.org" || r.Note != "stopplease" {
		t.Errorf("%+v", r)
	}
	for _, e := range []string{"", "no-at-sign", "a@localhost"} {
		r := Request{Ref: NewRef(), ScopeType: Host, Scope: "a.example.com", Email: e}
		if err := r.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("email %q: %v", e, err)
		}
	}
	long := Request{Ref: NewRef(), ScopeType: Host, Scope: "a.example.com", Email: "a@b.example", Note: strings.Repeat("x", 5000)}
	if err := long.Validate(); err != nil || len(long.Note) != MaxNote {
		t.Errorf("note length %d, %v", len(long.Note), err)
	}
	if ref := NewRef(); len(ref) != 14 || !strings.HasPrefix(ref, "OPT-") {
		t.Errorf("ref %q", ref)
	}
}

func FuzzNormalizeScope(f *testing.F) {
	for _, s := range []string{"example.com", "203.0.113.0/24", "::ffff:1.2.3.4/120", "a..b"} {
		f.Add("domain", s)
		f.Add("prefix", s)
	}
	f.Fuzz(func(t *testing.T, typ, scope string) {
		got, err := NormalizeScope(typ, scope)
		if err == nil {
			again, err2 := NormalizeScope(typ, got)
			if err2 != nil || again != got {
				t.Fatalf("not idempotent: %q -> %q -> %q (%v)", scope, got, again, err2)
			}
		}
	})
}
