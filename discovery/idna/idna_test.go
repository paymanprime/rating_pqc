package idna

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Vectors from RFC 3492 section 7.1 and well-known names.
var vectors = []struct{ in, out string }{
	{"他们为什么不说中文", "ihqwcrb4cv8a8dqg056pqjye"},
	{"他們爲什麽不說中文", "ihqwctvzc91f659drss3x8bo0yb"},
	{"почемужеонинеговорятпорусски", "b1abfaaepdrnnbgefbadotcwatmq2g4l"},
	{"3年b組金八先生", "3b-ww4c5e180e575a65lsy2b"},
	{"bücher", "bcher-kva"},
	{"münchen", "mnchen-3ya"},
	{"ü", "tda"},
	{"日本語", "wgv71a119e"},
	{"faß", "fa-hia"},
}

func TestVectors(t *testing.T) {
	for _, v := range vectors {
		got, err := Encode(v.in)
		if err != nil || got != v.out {
			t.Errorf("Encode(%q) = %q, %v; want %q", v.in, got, err, v.out)
		}
		back, err := Decode(v.out)
		if err != nil || back != v.in {
			t.Errorf("Decode(%q) = %q, %v; want %q", v.out, back, err, v.in)
		}
	}
}

func TestToASCII(t *testing.T) {
	ok := map[string]string{
		"bücher.com":            "xn--bcher-kva.com",
		"BÜCHER.com":            "xn--bcher-kva.com",
		"Example.COM":           "example.com",
		"xn--bcher-kva.com":     "xn--bcher-kva.com",
		"XN--BCHER-KVA.com":     "xn--bcher-kva.com",
		"日本語。jp":                "xn--wgv71a119e.jp",
		"ｅｘａｍｐｌｅ．ｃｏｍ":           "example.com",
		"münchen.de":            "xn--mnchen-3ya.de",
		"пример.испытание":      "xn--e1afmkfd.xn--80akhbyknj4f",
		"пример.рф":             "xn--e1afmkfd.xn--p1ai",
		"faß.de":                "xn--fa-hia.de",
		"परीक्षा":               "xn--11b5bs3a9aj6g",
		"Straße.example":        "xn--strae-oqa.example",
		"a.b":                   "a.b",
		"例え.テスト":                "xn--r8jz45g.xn--zckzah",
		"παράδειγμα.δοκιμή":     "xn--hxajbheg2az3al.xn--jxalpdlp",
		"xn--hxajbheg2az3al.gr": "xn--hxajbheg2az3al.gr",
	}
	for in, want := range ok {
		got, err := ToASCII(in)
		if err != nil || got != want {
			t.Errorf("ToASCII(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"xn--zzzz-.com", // invalid Punycode
		"xn--abc-.com",  // encodes only ASCII
		"ﬁle.com",       // ligature
		"ⓐbc.com",       // enclosed alphanumeric
		"𝐚bc.com",       // mathematical bold
		"a\u200db.com",  // zero-width joiner
		"a\u00adb.com",  // soft hyphen
		"́abc.com",      // begins with a combining mark
		"-bücher.com",   // leading hyphen
		"bü--cher.com",  // hyphens in positions 3 and 4
		"a\u3000b.com",  // ideographic space
		"İstanbul.com",  // lower-cases to two characters
		"bücher!.com",   // punctuation
		"™.com",         // letter-like symbol
	}
	for _, in := range bad {
		if got, err := ToASCII(in); err == nil {
			t.Errorf("ToASCII(%q) = %q, want an error", in, got)
		}
	}
}

func FuzzPunycode(f *testing.F) {
	for _, v := range vectors {
		f.Add(v.in)
		f.Add(v.out)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if enc, err := Encode(s); err == nil && utf8.ValidString(s) && !strings.ContainsRune(s, utf8.RuneError) {
			back, err := Decode(enc)
			if err != nil || back != s {
				t.Fatalf("round trip %q -> %q -> %q, %v", s, enc, back, err)
			}
		}
		if dec, err := Decode(s); err == nil {
			if !utf8.ValidString(dec) {
				t.Fatalf("Decode(%q) gave invalid UTF-8", s)
			}
		}
		if a, err := ToASCII(s); err == nil {
			for i := 0; i < len(a); i++ {
				if a[i] >= utf8.RuneSelf {
					t.Fatalf("ToASCII(%q) = %q is not ASCII", s, a)
				}
			}
			if again, err := ToASCII(a); err != nil || again != a {
				t.Fatalf("ToASCII not idempotent: %q -> %q -> %q, %v", s, a, again, err)
			}
		}
	})
}
