package pqcmm

import (
	"strings"
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	now := time.Date(2027, 2, 15, 0, 0, 0, 0, time.UTC)
	good := Report{Assessor: "Example Assurance Ltd", Independent: true, Date: now.AddDate(0, -2, 0),
		Scope: "Example Payroll 2026.12 (cloud and on-premises editions)", Product: "Example Payroll", Level: 3}
	if r := Check(good, now); !r.E4 || r.Level != 3 {
		t.Errorf("independent: %+v", r)
	}
	for _, c := range []struct {
		name string
		f    func(*Report)
		want string
	}{
		{"self-assessment", func(r *Report) { r.Independent = false }, "at most as E2"},
		{"no assessor", func(r *Report) { r.Assessor = " " }, "name the assessor"},
		{"undated", func(r *Report) { r.Date = time.Time{} }, "not dated"},
		{"future", func(r *Report) { r.Date = now.AddDate(0, 1, 0) }, "future"},
		{"old", func(r *Report) { r.Date = now.AddDate(-4, 0, 0) }, "three years"},
		{"no scope", func(r *Report) { r.Scope = "" }, "scope"},
		{"level 6", func(r *Report) { r.Level = 6 }, "not a level"},
		{"exclusions", func(r *Report) { r.Exclusions = true }, "no part excluded"},
		{"certificate only", func(r *Report) { r.CertificateOnly = true }, "certification alone"},
		{"another product", func(r *Report) { r.Scope = "Example HR Suite" }, "does not name the product"},
	} {
		r := good
		c.f(&r)
		res := Check(r, now)
		var all []string
		for _, f := range res.Findings {
			all = append(all, f.Detail)
		}
		if res.E4 || !strings.Contains(strings.Join(all, "\n"), c.want) {
			t.Errorf("%s: E4=%v %q", c.name, res.E4, all)
		}
	}
}
