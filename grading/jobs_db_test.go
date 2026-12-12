package grading

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/store/storetest"
)

// TestWeeklyReview (X-11): 40 analyst grades graded again by a signer, one
// rubric level off on a few; the review of the week counts them once, with
// kappa on rubric and grade and their intervals, and raises the full-level
// alert; a second run of the same Monday does nothing; the next week, with
// too few new pairs, is pooled.
func TestWeeklyReview(t *testing.T) {
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	ctx := context.Background()
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	const sup = "00000000-0000-4000-8000-0000000000c1"
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'Payroll', 'payroll.example')`, sup)
	monday := time.Date(2027, 8, 23, 0, 0, 0, 0, time.UTC)
	add := func(i int, r1 float64, g1 int, r2 float64, g2 int, at time.Time) {
		q := fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
		a := fmt.Sprintf("10000000-0000-4000-8000-%012d", i)
		x(`INSERT INTO pqr.answer (id, supplier_id, question_id, status) VALUES ($1, $2, $3, 'submitted')`, a, sup, fmt.Sprintf("Q%d", i))
		x(`INSERT INTO pqr.grade_queue (id, supplier_id, answer_id, question_id, state, rubric, grade, graded_by, graded_at)
			VALUES ($1, $2, $3, $4, 'graded', $5, $6, 'analyst@rating.example', $7)`, q, sup, a, fmt.Sprintf("Q%d", i), r1, g1, at.Add(-time.Hour))
		x(`INSERT INTO pqr.v3_pair (id, run, queue_id, stratum, position) VALUES ($1, 'double', $1, 'analyst@rating.example', $2)`, q, i)
		x(`INSERT INTO pqr.v3_grade (pair_id, grader, rubric, grade, graded_at) VALUES ($1, 'signer:c@rating.example', $2, $3, $4)`, q, r2, g2, at)
	}
	week := monday.AddDate(0, 0, -5)
	for i := 1; i <= 40; i++ {
		r, g := float64(i%3)/2, i%3
		r2, g2 := r, g
		if i%10 == 0 { // four pairs one level off on the rubric
			r2 = 0.5
			if r == 0.5 {
				r2 = 1
			}
		}
		if i == 7 { // one a full level apart
			r, r2 = 0, 1
		}
		add(i, r, g, r2, g2, week)
	}
	// A pair the analyst graded and graded again themselves does not count.
	x(`INSERT INTO pqr.v3_grade (pair_id, grader, rubric, grade, graded_at) VALUES ('00000000-0000-4000-8000-000000000001', 'signer:analyst@rating.example', 0, 0, $1)`,
		week.Add(-time.Hour))
	var metrics []string
	var mailed string
	j := &Jobs{DB: app, Metric: func(_ context.Context, name string, v float64) {
		metrics = append(metrics, fmt.Sprintf("%s=%.3f", name, v))
	},
		Alert: func(_ context.Context, subject, body string) error { mailed = subject + "\n" + body; return nil }}
	w, err := j.Review(ctx, monday)
	if err != nil || w == nil || w.Agreement == nil {
		t.Fatalf("%+v %v", w, err)
	}
	t.Logf("40 pairs: rubric %.3f [%.3f, %.3f], grade %.3f [%.3f, %.3f], joint %.3f; %s", w.Rubric, w.RubricLo, w.RubricHi, w.Grade, w.GradeLo, w.GradeHi, w.Joint, w.Alert)
	if w.Pairs != 40 || w.Grade != 1 || w.Rubric >= 1 || len(w.FullLevelApart) != 1 || !strings.Contains(w.Alert, "full rubric level") {
		t.Errorf("review %+v", w)
	}
	if !strings.Contains(mailed, "Rubric levels: kappa") || !strings.Contains(mailed, "A full level apart") || len(metrics) != 4 {
		t.Errorf("reported %v\n%s", metrics, mailed)
	}
	var counted, rows int
	_ = su.QueryRow(`SELECT count(*) FROM pqr.v3_pair WHERE reviewed_week = $1`, monday).Scan(&counted)
	_ = su.QueryRow(`SELECT count(*) FROM pqr.grading_week`).Scan(&rows)
	if counted != 40 || rows != 1 {
		t.Errorf("counted %d, %d weeks", counted, rows)
	}
	// Again for the same Monday: nothing.
	if w, err := j.Review(ctx, monday); err != nil || w != nil {
		t.Errorf("repeat: %+v %v", w, err)
	}
	// The next week: five new pairs, pooled.
	for i := 41; i <= 45; i++ {
		add(i, 1, 2, 1, 2, monday.AddDate(0, 0, 2))
	}
	w, err = j.Review(ctx, monday.AddDate(0, 0, 7))
	if err != nil || w.Pairs != 5 || w.Agreement != nil || !strings.Contains(w.Alert, "pooled") {
		t.Errorf("pooled week %+v %v", w, err)
	}
	var pooled bool
	_ = su.QueryRow(`SELECT pooled FROM pqr.grading_week WHERE week = $1`, monday.AddDate(0, 0, 7)).Scan(&pooled)
	_ = su.QueryRow(`SELECT count(*) FROM pqr.v3_pair WHERE reviewed_week IS NULL AND run = 'double'`).Scan(&counted)
	if !pooled || counted != 5 {
		t.Errorf("pooled %v, %d left for the next week", pooled, counted)
	}
	// The schedule queues one review a week.
	j.Now = func() time.Time { return monday.AddDate(0, 0, 15) }
	for i := 0; i < 2; i++ {
		if err := j.Schedule(ctx); err != nil {
			t.Fatal(err)
		}
	}
	_ = su.QueryRow(`SELECT count(*) FROM job WHERE kind = $1`, KindWeek).Scan(&rows)
	if rows != 1 {
		t.Errorf("%d reviews queued", rows)
	}
	if got := Monday(time.Date(2027, 8, 29, 23, 0, 0, 0, time.UTC)); !got.Equal(monday) {
		t.Errorf("Monday of Sunday 29 August: %v", got)
	}
}
