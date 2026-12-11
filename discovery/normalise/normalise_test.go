package normalise

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// reg is a small stand-in public-suffix list, so the cases do not depend on
// the compiled-in list's version. TestPSL uses the real one.
var suffixes = map[string]bool{"com": true, "org": true, "net": true, "uk": true, "co.uk": true, "github.io": true, "io": true, "de": true, "jp": true}

func reg(name string) (string, error) {
	ls := strings.Split(name, ".")
	for i := 0; i < len(ls); i++ {
		if suffixes[strings.Join(ls[i:], ".")] {
			if i == 0 {
				return "", errors.New("public suffix")
			}
			return strings.Join(ls[i-1:], "."), nil
		}
	}
	return "", errors.New("unknown suffix")
}

// TestCases covers each step (T-01). The first eighteen are the starter
// kit's; the rest cover IDNA, reserved names and the later additions.
func TestCases(t *testing.T) {
	cases := []struct {
		in   string
		kind Kind
		name string
	}{
		{"Example.COM", Domain, "example.com"},
		{"https://login.example.com/path?q=1", Host, "login.example.com"},
		{"user:pw@api.example.co.uk:8443", Host, "api.example.co.uk"},
		{"acme.github.io", Domain, "acme.github.io"},
		{"www.example.com.", Host, "www.example.com"},
		{"  # comment", Skip, ""},
		{"127.0.0.1", Rejected, ""},
		{"2130706433", Rejected, ""},
		{"0x7f000001", Rejected, ""},
		{"127.1", Rejected, ""},
		{"[::1]:443", Rejected, ""},
		{"::ffff:127.0.0.1", Rejected, ""},
		{"*.example.com", Rejected, ""},
		{"co.uk", Rejected, ""},
		{"exa_mple.com", Rejected, ""},
		{"-bad.example.com", Rejected, ""},
		{"localhost", Rejected, ""},
		{"bücher.example", Rejected, ""},
		// IDNA.
		{"bücher.de", Domain, "xn--bcher-kva.de"},
		{"https://WWW.Bücher.de/", Host, "www.xn--bcher-kva.de"},
		{"日本語。jp", Domain, "xn--wgv71a119e.jp"},
		{"１２７.０.０.１", Rejected, ""},
		{"ﬁle.com", Rejected, ""},
		// Reserved top-level domains.
		{"metadata.google.internal", Rejected, ""},
		{"printer.local", Rejected, ""},
		{"abc.onion", Rejected, ""},
		{"x.home.arpa", Rejected, ""},
		// Ports, paths and odd forms.
		{"example.com:0", Rejected, ""},
		{"example.com:http", Rejected, ""},
		{"https://example.com\\@evil.com", Domain, "example.com"},
		{"example.com#frag", Domain, "example.com"},
		{"exa mple.com", Rejected, ""},
		{"a..b.com", Rejected, ""},
		{strings.Repeat("a", 64) + ".com", Rejected, ""},
	}
	for _, c := range cases {
		got := Normalise(c.in, reg)
		if got.Kind != c.kind || got.Name != c.name {
			t.Errorf("%q: got %s %q (%s), want %s %q", c.in, got.Kind, got.Name, got.Reason, c.kind, c.name)
		}
		if got.Kind == Rejected && got.Reason == "" {
			t.Errorf("%q: refused without a reason", c.in)
		}
	}
	if l := Normalise("api.example.com:8443", reg); l.Port != 443 || !strings.Contains(l.Reason, "8443") {
		t.Errorf("port 8443: %+v", l)
	}
}

func TestPSL(t *testing.T) {
	for in, want := range map[string]Kind{
		"bbc.co.uk": Domain, "www.bbc.co.uk": Host, "co.uk": Rejected,
		"acme.github.io": Domain, "github.io": Rejected, "s3.amazonaws.com": Rejected,
		"example.com": Domain,
	} {
		if got := Normalise(in, PSL); got.Kind != want {
			t.Errorf("%q: %s (%s), want %s", in, got.Kind, got.Reason, want)
		}
	}
}

// TestAll: the 51st name is refused (T-01), as are repeats; skipped lines
// keep their numbers out of the result.
func TestAll(t *testing.T) {
	var b strings.Builder
	b.WriteString("# suppliers\n\n")
	for i := 1; i <= 51; i++ {
		fmt.Fprintf(&b, "supplier%d.com\r\n", i)
	}
	b.WriteString("supplier1.com\n")
	ls := All(b.String(), reg)
	if len(ls) != 52 {
		t.Fatalf("%d lines", len(ls))
	}
	if n := len(Accepted(ls)); n != MaxLines {
		t.Fatalf("%d accepted, want %d", n, MaxLines)
	}
	if l := ls[50]; l.Kind != Rejected || l.No != 53 || !strings.Contains(l.Reason, "at most 50") {
		t.Errorf("51st name: %+v", l)
	}
	if l := ls[51]; l.Kind != Rejected || !strings.Contains(l.Reason, "repeats line 3") {
		t.Errorf("repeat: %+v", l)
	}
}

// FuzzNormalise: never panics; anything accepted is a clean ASCII host name
// and normalising it again changes nothing.
func FuzzNormalise(f *testing.F) {
	for _, s := range []string{"example.com", "https://a.b.example.co.uk:8443/x", "1.2.3.4", "[::1]", "*.x.com", "a..b", "bücher.de", "ｅｘａｍｐｌｅ．ｃｏｍ"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		l := Normalise(s, reg)
		if l.Kind != Domain && l.Kind != Host {
			return
		}
		again := Normalise(l.Name, reg)
		if again.Name != l.Name || again.Kind != l.Kind {
			t.Fatalf("not idempotent: %q -> %q (%s) -> %q (%s)", s, l.Name, l.Kind, again.Name, again.Kind)
		}
		if len(l.Name) > 253 || strings.ContainsAny(l.Name, "/:@[]* \\") {
			t.Fatalf("accepted bad name %q from %q", l.Name, s)
		}
		for i := 0; i < len(l.Name); i++ {
			if c := l.Name[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
				t.Fatalf("accepted name %q has %q", l.Name, c)
			}
		}
	})
}
