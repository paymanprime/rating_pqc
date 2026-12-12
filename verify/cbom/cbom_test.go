package cbom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func read(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func observed(t *testing.T) []Observed {
	var fp map[string]string
	json.Unmarshal(read(t, "fingerprints.json"), &fp)
	return []Observed{{Endpoint: "api.example.com:443", Protocol: "tls",
		Groups: []string{"X25519MLKEM768", "X25519", "P-256"}, CertSHA256: []string{fp["leaf"], fp["intermediate"]}}}
}

func kinds(r *Result) string {
	var k []string
	for _, f := range r.Findings {
		k = append(k, f.Kind+": "+f.Detail)
	}
	return strings.Join(k, "; ")
}

func TestProfileCBOMs(t *testing.T) {
	for _, c := range []struct {
		file   string
		e3     bool
		expect string
	}{
		{"profile-1.7.json", true, "omission: observed P-256; not in the CBOM"},
		{"profile-1.6.json", true, "omission: observed P-256; not in the CBOM"},
		{"claims-cnsa-1.7.json", false, "contradiction: claims SecP384r1MLKEM1024; not observed"},
		{"wrong-cert-1.7.json", false, "contradiction: lists certificate"},
	} {
		r, err := Verify(read(t, c.file), observed(t))
		if err != nil {
			t.Fatal(err)
		}
		if r.E3 != c.e3 || !strings.Contains(kinds(r), c.expect) {
			t.Errorf("%s: E3=%v findings %q", c.file, r.E3, kinds(r))
		}
		t.Logf("%-22s CycloneDX %s, %s %s: E3=%v; %s", c.file, r.Spec, r.Product, r.Version, r.E3, kinds(r))
	}
}

// A hybrid named as the supplier likes is read from its parts in the dependency graph.
func TestCombinerFromParts(t *testing.T) {
	b := strings.Replace(string(read(t, "profile-1.7.json")), `"name": "X25519MLKEM768"`, `"name": "hybrid-kex-1"`, 1)
	r, err := Verify([]byte(b), observed(t))
	if err != nil || !r.E3 {
		t.Fatalf("E3=%v %v %s", r.E3, err, kinds(r))
	}
	var doc map[string]any
	json.Unmarshal([]byte(b), &doc)
	doc["dependencies"] = []any{map[string]any{"ref": "alg/hybrid", "dependsOn": []any{"alg/mlkem768", "alg/mldsa65"}}}
	nb, _ := json.Marshal(doc)
	b = string(nb)
	if r, _ = Verify([]byte(b), observed(t)); r.E3 || !strings.Contains(kinds(r), "cannot be read as a TLS group") {
		t.Errorf("a combiner of the wrong parts was read as a group: %s", kinds(r))
	}
}

func TestUndescribedEndpointAndOfficialExamples(t *testing.T) {
	obs := append(observed(t), Observed{Endpoint: "sftp.example.com:22", Protocol: "ssh", Groups: []string{"mlkem768x25519-sha256"}})
	r, _ := Verify(read(t, "profile-1.7.json"), obs)
	if !r.E3 || !strings.Contains(kinds(r), "endpoint not described") {
		t.Errorf("%s", kinds(r))
	}
	dir := "testdata/official"
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) != 5 {
		t.Fatalf("%d CycloneDX examples", len(files))
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		r, err := Verify(b, observed(t))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if r.E3 {
			t.Errorf("%s: E3 without our endpoint profile", f)
		}
		if strings.Contains(kinds(r), "schema") {
			t.Errorf("%s: the official example is not schema-valid: %s", f, kinds(r))
		}
		t.Logf("official %-34s %s: %s", strings.TrimPrefix(f, dir+"/"), r.Spec, kinds(r))
	}
}

func FuzzVerify(f *testing.F) {
	f.Add([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) { Verify(b, nil) })
}

func TestSchemaInvalidIsNotE3(t *testing.T) {
	var doc map[string]any
	json.Unmarshal(read(t, "profile-1.7.json"), &doc)
	doc["unexpected"] = true
	b, _ := json.Marshal(doc)
	r, err := Verify(b, observed(t))
	if err != nil {
		t.Fatal(err)
	}
	if r.E3 || !strings.Contains(kinds(r), `property "unexpected" is not allowed`) {
		t.Errorf("E3=%v %s", r.E3, kinds(r))
	}
}
