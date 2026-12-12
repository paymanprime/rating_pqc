// Package controls checks the SOC 2 control matrix (Stage 5 plan, "SOC 2
// Type I"; S-1, X-06): every criterion in scope is met by at least one
// control, every control is well formed, and the evidence for each is fresh
// enough on a given date. The matrix is data (matrix.json, the plan's
// appendix); the check runs in CI, and "admin controls stale" before the
// auditor's as-of date with the compliance platform's evidence dates.
package controls

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

//go:embed matrix.json
var matrixJSON []byte

// Matrix is the control matrix as built in.
func Matrix() ([]Control, error) { return Load(matrixJSON) }

// Criteria are the 2017 Trust Services Criteria (points of focus revised in
// 2022) for the categories in scope: Security (common criteria),
// Availability and Confidentiality.
var Criteria = func() []string {
	var c []string
	for _, x := range []struct {
		p string
		n int
	}{{"CC1.", 5}, {"CC2.", 3}, {"CC3.", 4}, {"CC4.", 2}, {"CC5.", 3}, {"CC6.", 8}, {"CC7.", 5}, {"CC8.", 1}, {"CC9.", 2}, {"A1.", 3}, {"C1.", 2}} {
		for i := 1; i <= x.n; i++ {
			c = append(c, fmt.Sprintf("%s%d", x.p, i))
		}
	}
	return c
}()

// Control is one control of the matrix.
type Control struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Owner     string   `json:"owner"`
	Criteria  []string `json:"criteria"`
	Frequency string   `json:"frequency"`
	Evidence  string   `json:"evidence"`
	Source    string   `json:"source"`
	SLA       string   `json:"sla,omitempty"` // event controls (Stage 6): before, 1bd, 30d, 30d-ahead
}

// maxAge is how old the latest evidence may be for each frequency, with a
// week's grace. Event-driven controls are sampled by the auditor instead.
var maxAge = map[string]time.Duration{
	"continuous": 8 * 24 * time.Hour, "weekly": 14 * 24 * time.Hour, "quarterly": 99 * 24 * time.Hour,
	"semiannual": 190 * 24 * time.Hour, "yearly": 372 * 24 * time.Hour, "event": 0,
}

// Load reads a control matrix.
func Load(b []byte) ([]Control, error) {
	var m []Control
	err := json.Unmarshal(b, &m)
	return m, err
}

// LoadEvidence reads the latest evidence date of each control, as the
// compliance platform exports it: {"SOC-14": "2027-04-12", ...}.
func LoadEvidence(b []byte) (map[string]time.Time, error) {
	var raw map[string]string
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for id, d := range raw {
		t, err := time.Parse("2006-01-02", d)
		if err != nil {
			return nil, fmt.Errorf("controls: %s: evidence date %q", id, d)
		}
		out[id] = t
	}
	return out, nil
}

// Check returns every problem with the matrix: a criterion in scope without
// a control, an unknown criterion, a control without an owner (C, P, M, or A
// for the analyst), a known frequency or an evidence source, and duplicates.
func Check(m []Control) []string {
	known := map[string]bool{}
	for _, c := range Criteria {
		known[c] = true
	}
	covered := map[string]bool{}
	ids := map[string]bool{}
	var p []string
	for _, c := range m {
		if ids[c.ID] {
			p = append(p, c.ID+": duplicate id")
		}
		ids[c.ID] = true
		if c.Owner != "C" && c.Owner != "P" && c.Owner != "M" && c.Owner != "A" {
			p = append(p, c.ID+": owner must be C, P, M or A")
		}
		if _, ok := maxAge[c.Frequency]; !ok {
			p = append(p, c.ID+": frequency "+c.Frequency)
		}
		if c.Evidence != "automated" && c.Evidence != "manual" || c.Source == "" {
			p = append(p, c.ID+": evidence type and source required")
		}
		// Stage 6: an event control's population is judged against its deadline.
		switch {
		case c.Frequency == "event" && !map[string]bool{"before": true, "1bd": true, "30d": true, "30d-ahead": true}[c.SLA]:
			p = append(p, c.ID+": an event control needs its deadline (sla: before, 1bd, 30d or 30d-ahead)")
		case c.Frequency != "event" && c.SLA != "":
			p = append(p, c.ID+": only event controls have a deadline")
		}
		for _, k := range c.Criteria {
			if !known[k] {
				p = append(p, c.ID+": unknown criterion "+k)
			}
			covered[k] = true
		}
	}
	for _, k := range Criteria {
		if !covered[k] {
			p = append(p, k+": no control")
		}
	}
	return p
}

// Stale lists controls whose latest evidence (by control id) is missing or
// too old on date asOf.
func Stale(m []Control, latest map[string]time.Time, asOf time.Time) []string {
	var s []string
	for _, c := range m {
		age := maxAge[c.Frequency]
		if age == 0 {
			continue
		}
		t, ok := latest[c.ID]
		if !ok {
			s = append(s, c.ID+": no evidence")
		} else if asOf.Sub(t) > age {
			s = append(s, fmt.Sprintf("%s: evidence from %s, older than its %s cycle allows", c.ID, t.Format("2006-01-02"), c.Frequency))
		}
	}
	sort.Strings(s)
	return s
}
