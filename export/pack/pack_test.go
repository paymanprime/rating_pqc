package pack

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"
)

func sample() *Pack {
	return &Pack{Tenant: "t", TenantName: "Alpha Bank", AsOf: "2027-03-15",
		Generated: time.Date(2027, 3, 21, 9, 0, 0, 0, time.UTC),
		Triage:    []TriageRow{{Supplier: "=HYPERLINK(\"http://x\")", Label: "+cmd", Band: "D", Class: "T1"}},
		Actions:   []Action{{Supplier: "@SUM(A1)", Detail: "-2+3"}}}
}

// CSV cells that a spreadsheet would read as a formula are made inert.
func TestCSVFormulaCells(t *testing.T) {
	p := sample()
	for _, part := range []string{"triage", "actions"} {
		b, err := p.CSV(part)
		if err != nil {
			t.Fatal(err)
		}
		recs, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs[1:] {
			for _, c := range r {
				if _, num := strconv.ParseFloat(c, 64); c != "" && num != nil && strings.ContainsRune("=+-@\t\r", rune(c[0])) {
					t.Errorf("%s: a live formula cell %q", part, c)
				}
			}
		}
	}
	if _, err := p.CSV("nonsense"); err == nil {
		t.Error("an unknown part")
	}
}

// The bundle is the same bytes each time, holds the README and the signed
// manifest, and nothing else besides the files.
func TestBundleDeterministic(t *testing.T) {
	files := map[string][]byte{"b/b.csv": []byte("b"), "a/a.json": []byte("{}")}
	one, err := Bundle(files, []byte(`{"manifest":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	two, _ := Bundle(files, []byte(`{"manifest":"x"}`))
	if !bytes.Equal(one, two) {
		t.Error("two bundles of the same files differ")
	}
	z, err := zip.NewReader(bytes.NewReader(one), int64(len(one)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range z.File {
		names = append(names, f.Name)
		if f.Name == "README.txt" {
			r, _ := f.Open()
			b, _ := io.ReadAll(r)
			r.Close()
			if !strings.Contains(string(b), "pqr-verify") || !strings.Contains(string(b), "verify_pack.py") {
				t.Errorf("README:\n%s", b)
			}
		}
	}
	if strings.Join(names, ",") != "README.txt,manifest.signed.json,a/a.json,b/b.csv" {
		t.Errorf("%v", names)
	}
	if _, err := Bundle(map[string][]byte{"../x": nil}, nil); err == nil {
		t.Error("an unsafe path was bundled")
	}
}

func TestMappingsAndJSON(t *testing.T) {
	ms, err := LoadMappings()
	if err != nil || len(ms) < 2 {
		t.Fatalf("%v %v", ms, err)
	}
	for _, m := range ms {
		if m.Status == "" || !strings.Contains(strings.ToLower(m.Notice), "not") {
			t.Errorf("%s: a mapping must say it does not claim compliance: %q", m.ID, m.Notice)
		}
	}
	b, err := sample().JSON("triage")
	if err != nil || !json.Valid(b) {
		t.Fatalf("%s %v", b, err)
	}
}

func TestClauses(t *testing.T) {
	cs, err := LoadClauses()
	if err != nil || len(cs) != 2 {
		t.Fatalf("%v %v", cs, err)
	}
	var sh Clause
	for _, c := range cs {
		if c.ID == "signed-handshake" {
			sh = c
		}
		if c.Approved() {
			t.Errorf("%s is marked approved before counsel approved it", c.ID)
		}
	}
	vals := map[string]string{"supplier": "Payroll Co", "endpoint": "sftp.payroll.example:22", "fix_by": "30 June 2027",
		"notice_days": "30", "retest": "{{supplier}} by our probes"}
	got, err := sh.Fill(vals)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "By 30 June 2027, Payroll Co shall produce E4 evidence") || !strings.Contains(got, "{{supplier}} by our probes") {
		t.Errorf("%s", got)
	}
	delete(vals, "fix_by")
	if _, err := sh.Fill(vals); err == nil {
		t.Error("filled without a date")
	}
}
