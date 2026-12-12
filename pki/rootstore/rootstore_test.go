package rootstore

import (
	"os"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/pki/textproto"
)

func fixtures(t testing.TB) ([]byte, []byte, []byte) {
	var out [3][]byte
	for i, f := range []string{"root_store.textproto", "root_store.certs", "additional.certs"} {
		b, err := os.ReadFile("testdata/" + f)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = b
	}
	return out[0], out[1], out[2]
}

// TestRealStore loads the real store as published by Chromium.
func TestRealStore(t *testing.T) {
	tp, certs, extra := fixtures(t)
	s, err := Load(tp, [][]byte{certs, extra}, "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Version < 1 || len(s.Anchors) < 50 {
		t.Fatalf("version %d, %d anchors", s.Version, len(s.Anchors))
	}
	t.Logf("version %d: %d anchors; P-256 roots %d, P-256 additional anchors %d, P-384 roots %d; unknown fields %v",
		s.Version, len(s.Anchors), s.CountKeyClass("ecdsa-p256", true), s.CountKeyClass("ecdsa-p256", false), s.CountKeyClass("ecdsa-p384", true), s.UnknownFields)
	// This fixture's Chrome store has three P-256 roots (Amazon Root CA 3,
	// GlobalSign ECC Root CA R4, e-Szigno Root CA 2017), the count Chrome gave on
	// 2 December 2026; and Google's WE1-WE4 and AE1 intermediates as additional
	// TLS anchors.
	if n := s.CountKeyClass("ecdsa-p256", true); n != 3 {
		t.Errorf("P-256 roots: %d, want 3", n)
	}
	var amazon3 *Anchor
	constrained := 0
	for i, a := range s.Anchors {
		if strings.Contains(a.Subject, "CN=Amazon Root CA 3") {
			amazon3 = &s.Anchors[i]
		}
		if len(a.Constraints) > 0 {
			constrained++
		}
		if a.KeyClass == "unknown" || a.Cert == nil {
			t.Errorf("anchor %s: key class %s", a.SHA256, a.KeyClass)
		}
	}
	// Golden example from the Stage 0 plan: Amazon Root CA 3 is a P-256 root.
	if amazon3 == nil || amazon3.KeyClass != "ecdsa-p256" {
		t.Errorf("Amazon Root CA 3: %+v", amazon3)
	}
	if _, err := Load(tp, [][]byte{certs}, "x", nil); err == nil {
		t.Error("additional TLS anchors must not resolve without additional.certs")
	}
	if constrained == 0 {
		t.Error("expected constrained anchors in the current store")
	}
}

func TestInvariants(t *testing.T) {
	tp, certs, extra := fixtures(t)
	files := [][]byte{certs, extra}
	s, err := Load(tp, files, "a", nil)
	if err != nil {
		t.Fatal(err)
	}
	// The version never goes backwards.
	prev := &Snapshot{Version: s.Version + 1, Anchors: s.Anchors}
	if _, err := Load(tp, files, "b", prev); err == nil || !strings.Contains(err.Error(), "version_major") {
		t.Errorf("version decrease: %v", err)
	}
	// A large change in the anchor count is refused.
	prev = &Snapshot{Version: s.Version, Anchors: append(append([]Anchor{}, s.Anchors...), s.Anchors[:len(s.Anchors)/5]...)}
	if _, err := Load(tp, files, "c", prev); err == nil || !strings.Contains(err.Error(), "anchor count") {
		t.Errorf("count change: %v", err)
	}
	// An anchor whose certificate is missing is refused.
	first := strings.Index(string(certs), "-----END CERTIFICATE-----") + len("-----END CERTIFICATE-----")
	if _, err := Load(tp, [][]byte{certs[first:], extra}, "d", nil); err == nil || !strings.Contains(err.Error(), "missing from the certificate files") {
		t.Errorf("missing cert: %v", err)
	}
	// An unknown constraint field is refused; an unknown top-level field is recorded.
	odd := strings.Replace(string(tp), "constraints: {", "constraints: {\n    new_kind_of_limit: 5", 1)
	if _, err := Load([]byte(odd), files, "e", nil); err == nil || !strings.Contains(err.Error(), "unknown constraint field") {
		t.Errorf("unknown constraint: %v", err)
	}
	odd = strings.Replace(string(tp), "version_major:", "future_field: 1\nversion_major:", 1)
	if s, err := Load([]byte(odd), files, "f", nil); err != nil || len(s.UnknownFields) == 0 {
		t.Errorf("unknown top-level field: %v", err)
	}
}

func TestTextprotoSyntax(t *testing.T) {
	src := `# comment
a: 1 b: -0x10; c: "x\"y" 'z\101\x41é'
m { n: true l: ["p", "q"] }
o < k: 3 >
e: []
r: [{ s: 1 }, { s: 2 }]`
	m, err := textproto.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := m.Get("b")[0].Int(); v != -16 {
		t.Errorf("b = %d", v)
	}
	if v, _ := m.Get("c")[0].String(); v != `x"yzAAé` {
		t.Errorf("c = %q", v)
	}
	if l := m.Get("m")[0].Msg.Get("l"); len(l) != 2 {
		t.Errorf("list %v", l)
	}
	if len(m.Get("e")) != 0 || len(m.Get("r")) != 2 {
		t.Error("lists")
	}
	for _, bad := range []string{`a: "unterminated`, `a { b: 1`, `a: `, `1a: 2`, `a: "\q"`, `a: [1 2]`} {
		if _, err := textproto.Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func FuzzTextproto(f *testing.F) {
	tp, _, _ := fixtures(f)
	f.Add(string(tp[:2000]))
	f.Add(`a: [{b: "\x41"}] c < d: 1 >`)
	f.Fuzz(func(t *testing.T, s string) { _, _ = textproto.Parse([]byte(s)) })
}
