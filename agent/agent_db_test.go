package agent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/convert"
	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

func writeFile(path, s string) error { return os.WriteFile(path, []byte(s), 0o600) }

const sup = "51515151-0000-4000-8000-000000000001"

// TestExtract: one run on a converted document, logged with model, prompt
// and digests; what passes the guard is stored as proposals, at most E2;
// what fails is logged with its reason. The model sees only the questions
// answered with the document.
func TestExtract(t *testing.T) {
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	var art string
	for _, q := range []string{
		`INSERT INTO pqr.supplier (id, name, domain) VALUES ('` + sup + `', 'Payroll', 'example.com')`,
	} {
		if _, err := su.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := su.QueryRow(`INSERT INTO pqr.artefact (supplier_id, filename, state, pages, detected_type) VALUES ($1, 'cbom-process.pdf', 'converted', 2, 'application/pdf')
		RETURNING id::text`, sup).Scan(&art); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"L1", "C5"} {
		if _, err := su.Exec(`INSERT INTO pqr.answer (supplier_id, question_id, status, artefact_id, submitted_at) VALUES ($1, $2, 'submitted', $3, now())`, sup, q, art); err != nil {
			t.Fatal(err)
		}
	}
	pages := map[string][]byte{
		convert.TextKey(art, 1): []byte("Cryptography Bill of Materials process\nA CycloneDX 1.7 CBOM is generated for each\nrelease of the Example Payroll service."),
		convert.TextKey(art, 2): []byte("Approved 3 December 2026 by Dana Smith, CISO."),
	}
	var prompt string
	m := scripted{"test-model", func(user string) string {
		prompt = user
		return reply(
			item{Question: "L1", Rubric: 1, Grade: "E2", Quotes: []string{"A CycloneDX 1.7 CBOM is generated for each release of the Example Payroll service."}, Reason: "a dated, approved process"},
			item{Question: "C5", Rubric: 1, Grade: "E2", Quotes: []string{"Our roadmap is aligned with every guidance document."}, Reason: "invented"},
			item{Question: "X2", Rubric: 1, Grade: "E1", Quotes: []string{"Approved 3 December 2026 by Dana Smith, CISO."}, Reason: "not asked"},
		)
	}}
	s := &Service{DB: app, Model: m, Bank: evidence.Default(),
		Get: func(_ context.Context, k string) ([]byte, error) {
			if b, ok := pages[k]; ok {
				return b, nil
			}
			return nil, errors.New("no such key")
		}}
	r, err := s.Extract(context.Background(), art)
	if err != nil || r.Accepted != 1 || r.Rejected != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	if !strings.Contains(prompt, "L1: ") || !strings.Contains(prompt, "C5: ") || strings.Contains(prompt, "X2: ") || !strings.Contains(prompt, "--- page 2 ---") {
		t.Errorf("prompt:\n%s", prompt)
	}
	var model, pv, in, out, rej string
	var acc, nrej int
	if err := su.QueryRow(`SELECT model, prompt, input_sha256, output_sha256, accepted, rejected, rejections::text FROM pqr.agent_run WHERE id = $1`, r.Run).
		Scan(&model, &pv, &in, &out, &acc, &nrej, &rej); err != nil {
		t.Fatal(err)
	}
	if model != "test-model" || pv != PromptVersion || len(in) != 64 || len(out) != 64 || acc != 1 || nrej != 2 ||
		!strings.Contains(rej, "does not appear in the document") || !strings.Contains(rej, "unknown question") {
		t.Errorf("run: %s %s %s %s %d %d %s", model, pv, in, out, acc, nrej, rej)
	}
	var q, state string
	var grade int
	if err := su.QueryRow(`SELECT question_id, grade, state FROM pqr.agent_proposal WHERE run_id = $1`, r.Run).Scan(&q, &grade, &state); err != nil {
		t.Fatal(err)
	}
	if q != "L1" || grade != 2 || state != "proposed" {
		t.Errorf("proposal %s E%d %s", q, grade, state)
	}
	// A model error is logged on the run, and the job retries.
	s.Model = failing{}
	if _, err := s.Extract(context.Background(), art); err == nil {
		t.Fatal("a model failure was not returned")
	}
	var e sql.NullString
	su.QueryRow(`SELECT error FROM pqr.agent_run WHERE model = 'failing' `).Scan(&e) //nolint:errcheck
	if !e.Valid || !strings.Contains(e.String, "overloaded") {
		t.Errorf("error logged: %v", e)
	}
	// A document attached to nothing submitted is not read.
	var other string
	su.QueryRow(`INSERT INTO pqr.artefact (supplier_id, filename, state, pages) VALUES ($1, 'x.pdf', 'converted', 1) RETURNING id::text`, sup).Scan(&other) //nolint:errcheck
	if r, err := s.Extract(context.Background(), other); err != nil || r.Skipped == "" {
		t.Errorf("%+v %v", r, err)
	}
}

type failing struct{}

func (failing) Name() string { return "failing" }
func (failing) Complete(context.Context, string, string) (Reply, error) {
	return Reply{}, fmt.Errorf("model API: HTTP 529 overloaded")
}
