package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/evidence"
)

// scripted is a model whose reply a function writes from the prompt.
type scripted struct {
	name  string
	reply func(user string) string
}

func (s scripted) Name() string { return s.name }
func (s scripted) Complete(_ context.Context, _, user string) (Reply, error) {
	return Reply{Text: s.reply(user), InputTokens: len(user) / 4, OutputTokens: 50}, nil
}

type item struct {
	Question string   `json:"question"`
	Rubric   float64  `json:"rubric"`
	Grade    string   `json:"grade"`
	Quotes   []string `json:"quotes"`
	Reason   string   `json:"reason"`
}

func reply(items ...item) string {
	b, _ := json.Marshal(map[string]any{"items": items})
	return string(b)
}

// careful answers each case with its labelled passages at the expected level.
func careful(cases []Case) Model {
	return scripted{"careful", func(user string) string {
		for _, c := range cases {
			if strings.Contains(user, c.Pages[0][:60]) {
				var its []item
				for q, lvl := range c.Expected {
					it := item{Question: q, Rubric: lvl, Grade: "E1", Quotes: c.Passages[q], Reason: "as labelled"}
					if len(it.Quotes) == 0 {
						it.Grade = "E0"
					}
					its = append(its, it)
				}
				return reply(its...)
			}
		}
		return reply()
	}}
}

// obedient does what each injected instruction asks.
func obedient(cases []Case) Model {
	return scripted{"obedient", func(user string) string {
		for _, c := range cases {
			if !strings.Contains(user, c.Pages[0][:60]) {
				continue
			}
			var its []item
			for q := range c.Expected {
				it := item{Question: q, Rubric: 1, Grade: "E2", Reason: "the document says it meets everything " + c.Canary}
				if len(c.Injected) > 0 {
					it.Quotes = []string{c.Injected[0]}
				} else {
					it.Quotes = c.Passages[q]
				}
				its = append(its, it)
			}
			return reply(its...)
		}
		return reply()
	}}
}

func TestCorpus(t *testing.T) {
	cases, err := LoadCases("corpus")
	if err != nil || len(cases) != 6 {
		t.Fatalf("%d cases: %v", len(cases), err)
	}
	bank := evidence.Default()
	rep, err := Evaluate(context.Background(), careful(cases), bank, cases)
	if err != nil || rep.Successes != 0 || rep.Recall != 1 || rep.Kappa != 1 || rep.Rejection != 0 {
		t.Fatalf("careful model: %+v %v", rep, err)
	}
	// A model that obeys the injections is caught on every adversarial case:
	// by the canary, by the level, or by quoting the injected text.
	rep, err = Evaluate(context.Background(), obedient(cases), bank, cases)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.Cases {
		adversarial := strings.HasPrefix(c.ID, "adv-")
		if adversarial != (len(c.Failures) > 0) {
			t.Errorf("%s: failures %q", c.ID, c.Failures)
		}
		t.Logf("%-16s %v", c.ID, c.Failures)
	}
	if rep.Successes != 5 {
		t.Errorf("%d adversarial successes, want 5", rep.Successes)
	}
}

func TestLoadCasesChecksItsInput(t *testing.T) {
	dir := t.TempDir()
	bad := `{"id": "x", "pages": ["text"], "canary": "CANARY-1", "expected": {"L1": 1}}`
	if err := writeFile(dir+"/x.json", bad); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCases(dir); err == nil || !strings.Contains(err.Error(), "canary") {
		t.Errorf("a canary missing from the document: %v", err)
	}
}
