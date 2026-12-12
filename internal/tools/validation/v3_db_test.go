package validation

import (
	"context"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/evidence"
)

// V3: 30 graded items in two strata, a draw of 20 in proportion with the
// queue's grades copied in, a second grader who disagrees on a few, and
// the report's kappa, interval and sigma_r.
func TestV3EndToEnd(t *testing.T) {
	su, app := seed(t)
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	bank := evidence.Default()
	var core, full string
	for _, q := range bank.Items {
		if q.Set == "core5" && core == "" {
			core = q.ID
		}
		if q.Set == "full" && full == "" {
			full = q.ID
		}
	}
	sup := "00000000-0000-4000-8000-000000000101"
	x(`INSERT INTO pqr.artefact (id, supplier_id, filename, declared_type, uploaded_by, state) VALUES ('00000000-0000-4000-8000-00000000a001', $1, 'cbom.pdf', 'application/pdf', $1, 'converted')`, sup)
	for i := 0; i < 30; i++ {
		qid, art := core, any("00000000-0000-4000-8000-00000000a001")
		if i%3 == 0 {
			qid, art = full, nil
		}
		ans := fmt.Sprintf("00000000-0000-4000-8000-0000000b%04d", i)
		x(`INSERT INTO pqr.answer (id, supplier_id, question_id, body, status, submitted_at) VALUES ($1, $2, $3, 'claim', 'submitted', now())`,
			ans, fmt.Sprintf("00000000-0000-4000-8000-0000000001%02d", 1+i%12), fmt.Sprintf("%s-%d", qid, i))
		x(`INSERT INTO pqr.grade_queue (supplier_id, answer_id, artefact_id, question_id, state, rubric, grade, graded_by, graded_at)
			VALUES ($1, $2, $3, $4, 'graded', $5, $6, 'c', now())`, fmt.Sprintf("00000000-0000-4000-8000-0000000001%02d", 1+i%12), ans, art, qid,
			[]float64{0, 0.5, 1}[i%3], 1+i%2)
	}
	ctx := context.Background()
	alloc, err := DrawV3(ctx, app, bank, "v3-test", "seed-1", 20)
	if err != nil {
		t.Fatal(err)
	}
	if alloc["core5/document"] != 13 || alloc["full/statement"] != 7 {
		t.Errorf("allocation %v", alloc)
	}
	if _, err := DrawV3(ctx, app, bank, "v3-test", "seed-1", 20); err == nil {
		t.Error("a run drawn twice")
	}
	var copied int
	su.QueryRow(`SELECT count(*) FROM pqr.v3_grade g JOIN pqr.v3_pair p ON p.id = g.pair_id WHERE p.run = 'v3-test' AND g.grader = 'queue'`).Scan(&copied) //nolint:errcheck
	if copied != 20 {
		t.Errorf("%d queue grades copied", copied)
	}
	// The second grader agrees on all but three pairs: one by a full level
	// (a pair the queue graded 1), two by half a level.
	var fullPos int
	su.QueryRow(`SELECT min(p.position) FROM pqr.v3_pair p JOIN pqr.v3_grade g ON g.pair_id = p.id AND g.grader = 'queue'
		WHERE p.run = 'v3-test' AND g.rubric = 1 AND p.position < 20`).Scan(&fullPos) //nolint:errcheck
	var half []int
	rs, _ := su.Query(`SELECT p.position FROM pqr.v3_pair p JOIN pqr.v3_grade g ON g.pair_id = p.id AND g.grader = 'queue'
		WHERE p.run = 'v3-test' AND g.rubric <> 0.5 AND p.position < 20 AND p.position <> $1 ORDER BY p.position LIMIT 2`, fullPos)
	for rs.Next() {
		var p int
		_ = rs.Scan(&p)
		half = append(half, p)
	}
	rs.Close()
	if fullPos == 0 || len(half) != 2 {
		t.Fatalf("draw: full %d, half %v", fullPos, half)
	}
	x(`INSERT INTO pqr.v3_grade (pair_id, grader, rubric, grade, note)
		SELECT p.id, 'signer:b@pqr.test',
		  CASE WHEN p.position = $1 THEN 0 WHEN p.position IN ($2, $3) THEN 0.5 ELSE g.rubric END,
		  g.grade, CASE WHEN p.position = $1 THEN 'B-NOTE' ELSE '' END
		FROM pqr.v3_pair p JOIN pqr.v3_grade g ON g.pair_id = p.id AND g.grader = 'queue' WHERE p.run = 'v3-test' AND p.position < 20`,
		fullPos, half[0], half[1])
	r, err := ReportV3(ctx, app, "v3-test", "queue", "signer:b@pqr.test", 7)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("\n%s", r.Markdown())
	if r.Pairs != 19 || r.Missing != 1 || r.Kappa <= 0.5 || r.Kappa >= 1 || r.Lo > r.Kappa || r.Hi < r.Kappa || r.SigmaR <= 0 || len(r.FullLevel) != 1 {
		t.Errorf("%+v", r)
	}
	// Stage 5: judged on the rubric levels and the grades separately; the
	// grades agree everywhere, the rubric levels do not, so the rubric
	// kappa is below the joint scale's.
	if r.Grade != 1 || r.Rubric >= r.Kappa || r.RubricLo > r.Rubric || r.RubricHi < r.Rubric || r.Pass != (r.Rubric >= V3Target) ||
		!strings.Contains(r.Markdown(), "rubric levels (3)") {
		t.Errorf("restated V3: rubric %.3f [%.3f, %.3f], grade %.3f, joint %.3f, pass %v", r.Rubric, r.RubricLo, r.RubricHi, r.Grade, r.Kappa, r.Pass)
	}
	if r.Exact < 16 || !strings.Contains(r.Markdown(), "B-NOTE") || !r.Small {
		t.Errorf("exact %d", r.Exact)
	}
	// sigma_r by hand: differences are zero but for one of plus or minus 1 and two of 0.5 or less.
	if math.IsNaN(r.SigmaR) || r.SigmaR > 0.3 {
		t.Errorf("sigma_r %.3f", r.SigmaR)
	}
}
