package schema

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestKeywordsCovered: every keyword the embedded schemas use is one this
// validator handles or knows to be an annotation.
func TestKeywordsCovered(t *testing.T) {
	unknown := map[string]bool{}
	var walk func(s any)
	walk = func(s any) {
		m, ok := s.(map[string]any)
		if !ok {
			return
		}
		for k, v := range m {
			if !Keywords[k] {
				unknown[k] = true
			}
			switch k {
			case "properties", "definitions", "patternProperties":
				if mm, ok := v.(map[string]any); ok {
					for _, x := range mm {
						walk(x)
					}
				}
			case "allOf", "anyOf", "oneOf":
				if l, ok := v.([]any); ok {
					for _, x := range l {
						walk(x)
					}
				}
			case "items":
				if l, ok := v.([]any); ok {
					for _, x := range l {
						walk(x)
					}
				} else {
					walk(v)
				}
			case "not", "if", "then", "else", "additionalProperties", "additionalItems":
				walk(v)
			}
		}
	}
	fs := Files()
	if len(fs) != 5 {
		t.Fatalf("%d schemas embedded", len(fs))
	}
	for _, d := range fs {
		walk(d)
	}
	if len(unknown) > 0 {
		var ks []string
		for k := range unknown {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		t.Fatalf("keywords not handled: %v", ks)
	}
}

func valid(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var head struct{ SpecVersion string }
	_ = json.Unmarshal(b, &head)
	f, ok := ForSpec(head.SpecVersion)
	if !ok {
		t.Fatalf("%s: spec %q", path, head.SpecVersion)
	}
	errs, err := Validate(f, b)
	if err != nil || len(errs) > 0 {
		t.Errorf("%s (CycloneDX %s): %v %v", filepath.Base(path), head.SpecVersion, err, errs)
	}
}

// Our profile fixtures and CycloneDX's own CBOM examples are valid, as
// Python's jsonschema found them for the plan.
func TestValidDocuments(t *testing.T) {
	ms, _ := filepath.Glob("../testdata/*.json")
	os2, _ := filepath.Glob("../testdata/official/*.json")
	n := 0
	for _, m := range append(ms, os2...) {
		if strings.HasSuffix(m, "fingerprints.json") {
			continue
		}
		valid(t, m)
		n++
	}
	if n != 9 {
		t.Errorf("%d documents checked, want 4 fixtures and 5 official examples", n)
	}
}

func TestInvalidDocuments(t *testing.T) {
	base, _ := os.ReadFile("../testdata/profile-1.7.json")
	var doc map[string]any
	if err := json.Unmarshal(base, &doc); err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(map[string]any)) []byte {
		var d map[string]any
		_ = json.Unmarshal(base, &d)
		f(d)
		b, _ := json.Marshal(d)
		return b
	}
	for _, c := range []struct {
		name string
		doc  []byte
		want string
	}{
		{"wrong bomFormat", mutate(func(d map[string]any) { d["bomFormat"] = "SPDX" }), "/bomFormat"},
		{"no bomFormat", mutate(func(d map[string]any) { delete(d, "bomFormat") }), `"bomFormat" is required`},
		{"unknown top-level field", mutate(func(d map[string]any) { d["score"] = 99 }), `property "score" is not allowed`},
		{"bad serial number", mutate(func(d map[string]any) { d["serialNumber"] = "12345" }), "/serialNumber"},
		{"component type not in the enum", mutate(func(d map[string]any) {
			d["components"].([]any)[0].(map[string]any)["type"] = "magic"
		}), "/components/0"},
		{"version as a string", mutate(func(d map[string]any) { d["version"] = "1" }), "/version: is string, want integer"},
		{"not JSON", []byte("{"), "not JSON"},
	} {
		errs, err := Validate("bom-1.7.schema.json", c.doc)
		if err != nil {
			t.Fatal(err)
		}
		var all []string
		for _, e := range errs {
			all = append(all, e.String())
		}
		if !strings.Contains(strings.Join(all, "\n"), c.want) {
			t.Errorf("%s: %v", c.name, all)
		}
	}
}

func FuzzValidate(f *testing.F) {
	b, _ := os.ReadFile("../testdata/profile-1.6.json")
	f.Add(b)
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<16 {
			return
		}
		_, _ = Validate("bom-1.6.schema.json", raw)
	})
}
