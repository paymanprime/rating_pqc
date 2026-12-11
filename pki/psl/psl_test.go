package psl

import "testing"

func TestPublicSuffix(t *testing.T) {
	cases := []struct{ in, suffix, etld1 string }{
		{"www.example.com", "com", "example.com"},
		{"example.co.uk", "co.uk", "example.co.uk"},
		{"a.b.example.co.uk", "co.uk", "example.co.uk"},
		{"bucket.s3.amazonaws.com", "s3.amazonaws.com", "bucket.s3.amazonaws.com"},
		{"foo.github.io", "github.io", "foo.github.io"},
		{"www.ck", "ck", "www.ck"},                                 // exception rule !www.ck
		{"a.b.ck", "b.ck", "a.b.ck"},                               // wildcard *.ck
		{"example.unknowntld", "unknowntld", "example.unknowntld"}, // implicit "*" rule
		{"WWW.Example.COM.", "com", "example.com"},
	}
	for _, c := range cases {
		s, _ := PublicSuffix(c.in)
		if s != c.suffix {
			t.Errorf("PublicSuffix(%q) = %q, want %q", c.in, s, c.suffix)
		}
		e, err := EffectiveTLDPlusOne(c.in)
		if err != nil || e != c.etld1 {
			t.Errorf("EffectiveTLDPlusOne(%q) = %q, %v; want %q", c.in, e, err, c.etld1)
		}
	}
	for _, s := range []string{"com", "co.uk", "s3.amazonaws.com", "github.io", "uk"} {
		if !IsPublicSuffix(s) {
			t.Errorf("IsPublicSuffix(%q) = false", s)
		}
		if _, err := EffectiveTLDPlusOne(s); err == nil {
			t.Errorf("EffectiveTLDPlusOne(%q) should fail", s)
		}
	}
	for _, s := range []string{"example.com", "bbc.co.uk"} {
		if IsPublicSuffix(s) {
			t.Errorf("IsPublicSuffix(%q) = true", s)
		}
	}
	if _, icann := PublicSuffix("example.com"); !icann {
		t.Error("com should come from the ICANN section")
	}
	if _, icann := PublicSuffix("x.github.io"); icann {
		t.Error("github.io should come from the private section")
	}
	if len(Version()) != 64 {
		t.Error("version")
	}
}
