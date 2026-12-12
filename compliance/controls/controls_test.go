package controls

import (
	"strings"
	"testing"
	"time"
)

func load(t *testing.T) []Control {
	m, err := Matrix()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestMatrix(t *testing.T) {
	m := load(t)
	if p := Check(m); len(p) != 0 {
		t.Fatalf("matrix problems: %v", p)
	}
	load := map[string]int{}
	auto := 0
	for _, c := range m {
		load[c.Owner]++
		if c.Evidence == "automated" {
			auto++
		}
	}
	t.Logf("%d controls cover all %d criteria in scope; owners C %d, P %d, M %d; %d with automated evidence",
		len(m), len(Criteria), load["C"], load["P"], load["M"], auto)
	// The plan's figures: 39 controls, 38 criteria; C 5, P 17, M 17; 21 automated.
	if len(m) != 39 || len(Criteria) != 38 || load["C"] != 5 || load["P"] != 17 || load["M"] != 17 || auto != 21 {
		t.Errorf("the matrix differs from the plan's appendix")
	}
	// Each mistake is caught.
	drop := []Control{}
	for _, c := range m {
		if c.ID != "SOC-28" {
			drop = append(drop, c)
		}
	}
	if p := Check(drop); len(p) != 1 || p[0] != "A1.1: no control" {
		t.Errorf("dropping capacity monitoring: %v", p)
	}
	bad := append([]Control(nil), m...)
	bad[0].Criteria = append(bad[0].Criteria, "CC10.1")
	bad[1].Owner = "X"
	bad[2].Frequency = "sometimes"
	bad = append(bad, m[3])
	if p := Check(bad); len(p) != 4 {
		t.Errorf("want 4 problems, got %v", p)
	}
}

func TestStale(t *testing.T) {
	m := load(t)
	asOf := time.Date(2027, 7, 31, 0, 0, 0, 0, time.UTC)
	latest := map[string]time.Time{}
	for _, c := range m {
		latest[c.ID] = asOf.Add(-24 * time.Hour)
	}
	latest["SOC-14"] = time.Date(2027, 4, 12, 0, 0, 0, 0, time.UTC) // quarterly access review, 110 days before
	latest["SOC-27"] = time.Date(2027, 6, 16, 0, 0, 0, 0, time.UTC) // June restore drill: fine
	delete(latest, "SOC-25")                                        // no tabletop yet
	s := Stale(m, latest, asOf)
	if len(s) != 2 || !strings.HasPrefix(s[0], "SOC-14") || !strings.HasPrefix(s[1], "SOC-25") {
		t.Errorf("stale: %v", s)
	}
	t.Logf("as of 31 July: %v", s)
}

func TestLoadEvidence(t *testing.T) {
	e, err := LoadEvidence([]byte(`{"SOC-14": "2027-04-12", "SOC-27": "2027-06-16"}`))
	if err != nil || len(e) != 2 || e["SOC-14"].Day() != 12 {
		t.Fatalf("%v %v", e, err)
	}
	if _, err := LoadEvidence([]byte(`{"SOC-14": "12 April"}`)); err == nil {
		t.Error("a date in another form was accepted")
	}
}
