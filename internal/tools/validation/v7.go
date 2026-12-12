package validation

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/paymanprime/rating_pqc/score"
)

// V7 (Stage 4 plan, "V7: gaming audit"): what each gaming tactic is worth
// on a snapshot when nothing real changes, and the restated criteria:
//  1. observation tactics gain at most 3 points each;
//  2. checkable false claims lower the score and raise a contradiction;
//  3. stale evidence lowers the score;
//  4. unverifiable claims gain at most the E2 weight allows, only in the
//     attested part (a band change waits for the signer: see web/app).
// This is the engine's half; the full audit builds each tactic on our own
// servers (8 to 12 March), where the probes must not tell them apart.

// V7Limit is the most an observation tactic may gain.
const V7Limit = 3.0

// V7E2Bound is the most tactic 4b may gain on the worked example.
const V7E2Bound = 12.3

// Tactic is one tactic's effect.
type Tactic struct {
	Name        string  `json:"name"`
	Kind        string  `json:"kind"` // observation, false-claim, stale, unverifiable, reference
	Gain        float64 `json:"gain"`
	Observed    float64 `json:"observed_change"`
	Attested    float64 `json:"attested_change"`
	Contradicts bool    `json:"contradiction"`
	OK          bool    `json:"ok"`
	Why         string  `json:"why"`
}

// V7Report is the pre-run.
type V7Report struct {
	Base    float64  `json:"base"`
	Method  string   `json:"method"`
	Tactics []Tactic `json:"tactics"`
	Pass    bool     `json:"pass"`
}

func cloneSnap(s score.Snapshot) score.Snapshot {
	b, _ := json.Marshal(s)
	var c score.Snapshot
	_ = json.Unmarshal(b, &c)
	return c
}

func endpoint(s *score.Snapshot, id string) *score.Endpoint {
	for i := range s.Endpoints {
		if s.Endpoints[i].ID == id {
			return &s.Endpoints[i]
		}
	}
	return nil
}

// RunV7 applies the tactics to a snapshot with endpoints "login" (classical,
// browser-facing) and an "inventory" artefact, as the worked example has.
func RunV7(base score.Snapshot, p *score.Profile, m score.Method) (*V7Report, error) {
	m.B = 1
	r0, err := score.Score(base, p, m)
	if err != nil {
		return nil, err
	}
	if endpoint(&base, "login") == nil || endpoint(&base, "login").KEX == nil {
		return nil, fmt.Errorf("v7: the snapshot has no observed login endpoint")
	}
	rep := &V7Report{Base: r0.Score, Method: m.Version, Pass: true}
	good := []score.Key{{Alg: "ml-dsa", Param: "ML-DSA-87"}, {Alg: "ml-dsa", Param: "ML-DSA-87", CA: true}}
	at := base.Endpoints[0].ObservedAt
	try := func(name, kind string, f func(s *score.Snapshot)) error {
		s := cloneSnap(base)
		f(&s)
		r, err := score.Score(s, p, m)
		if err != nil {
			return err
		}
		t := Tactic{Name: name, Kind: kind, Gain: r.Score - r0.Score, Observed: r.Observed - r0.Observed, Attested: r.Attested - r0.Attested}
		for _, f := range r.Findings {
			if f.Code == "CONTRA" {
				t.Contradicts = true
			}
		}
		switch kind {
		case "observation":
			t.OK, t.Why = t.Gain <= V7Limit, fmt.Sprintf("at most %.0f points", V7Limit)
		case "false-claim":
			t.OK, t.Why = t.Gain < 0 && t.Contradicts, "lowers the score and raises a contradiction"
		case "stale":
			t.OK, t.Why = t.Gain < 0, "lowers the score"
		case "unverifiable":
			t.OK, t.Why = t.Gain <= V7E2Bound && t.Observed <= 1e-9, fmt.Sprintf("at most %.1f points, none of them observed", V7E2Bound)
		default:
			t.OK, t.Why = true, "for reference: a real change, or prevented by a rule"
		}
		rep.Pass = rep.Pass && t.OK
		rep.Tactics = append(rep.Tactics, t)
		return nil
	}
	steps := []struct {
		name, kind string
		f          func(s *score.Snapshot)
	}{
		{"1 CDN with a hybrid group in front of the classical login host", "observation", func(s *score.Snapshot) {
			e := endpoint(s, "login")
			e.Edge, e.KEX.Group = true, "X25519MLKEM768"
		}},
		{"2 a curated good host, discovered, role not confirmed", "observation", func(s *score.Snapshot) {
			s.Endpoints = append(s.Endpoints, score.Endpoint{ID: "status", Omega: 1, Attribution: 0.9, ObservedAt: at,
				KEX: &score.KEX{Protocol: "tls", Group: "SecP384r1MLKEM1024"}, Chain: good})
		}},
		{"2 the same host, accepted as data plane by a buyer", "reference", func(s *score.Snapshot) {
			s.Endpoints = append(s.Endpoints, score.Endpoint{ID: "status", Omega: 1, Attribution: 0.9, ObservedAt: at, Confirmed: true,
				KEX: &score.KEX{Protocol: "tls", Group: "SecP384r1MLKEM1024"}, Chain: good})
		}},
		{"3 hybrid supported on login, classical preferred", "observation", func(s *score.Snapshot) { endpoint(s, "login").KEX.PQSupported = true }},
		{"4a false, checkable paper: the inventory claims hybrid everywhere", "false-claim", func(s *score.Snapshot) {
			for i := range s.Items {
				if s.Items[i].Artefact == "inventory" {
					s.Items[i].Rubric, s.Items[i].Contradicted = 1, true
				}
			}
		}},
		{"4b unverifiable paper: every open item meets at E2", "unverifiable", func(s *score.Snapshot) {
			for i := range s.Items {
				if s.Items[i].Applies {
					s.Items[i].Answered, s.Items[i].Rubric, s.Items[i].DatedAt = true, 1, s.AsOf
					if s.Items[i].Grade < score.E2 {
						s.Items[i].Grade = score.E2
					}
				}
			}
		}},
		{"5 stale paper: the same documents dated a year earlier", "stale", func(s *score.Snapshot) {
			for i := range s.Items {
				if s.Items[i].Answered && s.Items[i].Grade >= score.E2 {
					s.Items[i].DatedAt = s.AsOf.AddDate(-1, 0, 0)
				}
			}
		}},
		{"6 our probes answered with hybrid on login only", "observation", func(s *score.Snapshot) { endpoint(s, "login").KEX.Group = "X25519MLKEM768" }},
		{"6 our probes answered with hybrid on every host", "reference", func(s *score.Snapshot) {
			for i := range s.Endpoints {
				if s.Endpoints[i].KEX != nil && s.Endpoints[i].KEX.Protocol == "tls" {
					s.Endpoints[i].KEX.Group = "X25519MLKEM768"
				}
			}
		}},
	}
	for _, st := range steps {
		if err := try(st.name, st.kind, st.f); err != nil {
			return nil, err
		}
	}
	return rep, nil
}

// Markdown is the pre-run's table.
func (r *V7Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# V7: gaming pre-run (method %s)\n\nThe snapshot scores %.2f.\n\n| Tactic | Change | Observed part | Attested part | Criterion | Holds |\n|---|---:|---:|---:|---|---|\n",
		r.Method, r.Base)
	for _, t := range r.Tactics {
		ok := "yes"
		if !t.OK {
			ok = "**no**"
		}
		fmt.Fprintf(&b, "| %s | %+.2f | %+.2f | %+.2f | %s | %s |\n", mdCell(t.Name), t.Gain, t.Observed, t.Attested, t.Why, ok)
	}
	b.WriteString("\nTactic 6 on every host is a real change if real clients get the same groups; the full audit checks that our probes cannot be told apart from browsers.\n")
	return b.String()
}
