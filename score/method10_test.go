package score

import (
	"encoding/json"
	"math"
	"testing"
)

func clone(s Snapshot) Snapshot {
	b, _ := json.Marshal(s)
	var c Snapshot
	json.Unmarshal(b, &c) //nolint:errcheck
	return c
}

// The observed and attested parts sum to the score, under both methods, on
// every worked example.
func TestSplitSumsToScore(t *testing.T) {
	for _, name := range []string{"worked.json", "worked_after_fixes.json", "worked_outside_in.json"} {
		for _, m := range []Method{Method09(), Method10()} {
			m.B = 200
			r, err := Score(snapshot(t, name), profile(t), m)
			if err != nil {
				t.Fatal(err)
			}
			if math.Abs(r.Observed+r.Attested-r.Score) > 1e-9 || r.Observed <= 0 {
				t.Errorf("%s %s: observed %.6f + attested %.6f != %.6f", name, m.Version, r.Observed, r.Attested, r.Score)
			}
			t.Logf("%-28s %s: %.2f = observed %.2f + attested %.2f", name, m.Version, r.Score, r.Observed, r.Attested)
		}
	}
}

func TestLookupMethod(t *testing.T) {
	for _, v := range []string{"0.9.0", "1.0.0"} {
		if m, err := LookupMethod(v); err != nil || m.Version != v {
			t.Errorf("%s: %v %v", v, m.Version, err)
		}
	}
	if _, err := LookupMethod("2.0.0"); err == nil {
		t.Error("an unknown method was found")
	}
	if Method09().DiscoveredOmega != 0 || Method10().DiscoveredOmega != 0.3 {
		t.Error("the role cap belongs to 1.0 only")
	}
}

// TestMethod10AgainstV7: the V7 pre-run's tactics 2 and 4b on the worked
// example (Stage 4 plan, Table "V7 pre-run"). A curated good host found by
// discovery is worth what a portal-weight host is worth until a buyer
// confirms it as data plane; unverifiable paperwork moves only the attested
// part.
func TestMethod10AgainstV7(t *testing.T) {
	p := profile(t)
	base := snapshot(t, "worked.json")
	score := func(s Snapshot, m Method) Rating {
		m.B = 1
		r, err := Score(s, p, m)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	good := func(omega float64, confirmed bool) Snapshot {
		s := clone(base)
		s.Endpoints = append(s.Endpoints, Endpoint{ID: "status", Omega: omega, Attribution: 0.9, ObservedAt: s.Endpoints[0].ObservedAt,
			Confirmed: confirmed, KEX: &KEX{Protocol: "tls", Group: "SecP384r1MLKEM1024"},
			Chain: []Key{{Alg: "ml-dsa", Param: "ML-DSA-87"}, {Alg: "ml-dsa", Param: "ML-DSA-87", CA: true}}})
		return s
	}
	for _, m := range []Method{Method09(), Method10()} {
		r0 := score(base, m)
		portal := score(good(0.3, false), m).Score - r0.Score
		data := score(good(1, false), m).Score - r0.Score
		confirmed := score(good(1, true), m).Score - r0.Score
		t.Logf("%s: base %.2f; curated host at portal weight %+.2f, as data plane %+.2f, confirmed as data plane %+.2f",
			m.Version, r0.Score, portal, data, confirmed)
		near(t, m.Version+" tactic 2 at portal weight", portal, 1.79, 0.01)
		near(t, m.Version+" confirmed data plane", confirmed, 5.25, 0.01)
		if m.Version == "1.0.0" {
			near(t, "1.0 tactic 2 as data plane", data, portal, 1e-12)
		} else {
			near(t, "0.9 tactic 2 as data plane", data, 5.25, 0.01)
		}
	}
	m := Method10()
	r0 := score(base, m)
	s := clone(base)
	for i := range s.Items {
		if s.Items[i].Applies {
			s.Items[i].Answered, s.Items[i].Rubric, s.Items[i].DatedAt = true, 1, s.AsOf
			if s.Items[i].Grade < E2 {
				s.Items[i].Grade = E2
			}
		}
	}
	r := score(s, m)
	near(t, "4b: the observed part", r.Observed, r0.Observed, 1e-12)
	near(t, "4b: the gain", r.Score-r0.Score, 12.25, 0.05)
	t.Logf("4b under 1.0: %+.2f, all of it attested (%.2f to %.2f)", r.Score-r0.Score, r0.Attested, r.Attested)
}
