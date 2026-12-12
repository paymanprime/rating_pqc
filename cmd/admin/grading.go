package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/grading"
)

// gradingCmd: "admin grading review -week YYYY-MM-DD | check -since
// YYYY-MM-DD -analysts a@x,b@y" (Stage 5, double grading). review runs a
// week's review now (the worker runs it every Monday); check reproduces the
// sample, as the auditor does: every analyst grade since the date that the
// keyed hash picks is in the double-graded run, and no other is.
func gradingCmd(ctx context.Context, db *sql.DB, tokenKey []byte, args []string) error {
	usage := errors.New("grading review -week YYYY-MM-DD | check -since YYYY-MM-DD -analysts EMAIL,EMAIL")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("grading "+args[0], flag.ContinueOnError)
	week := fs.String("week", "", "the Monday after the week to review")
	since := fs.String("since", "", "first day of grades to check")
	analysts := fs.String("analysts", "", "the analysts' email addresses")
	if err := fs.Parse(args[1:]); err != nil {
		return usage
	}
	switch args[0] {
	case "review":
		d, err := time.Parse("2006-01-02", *week)
		if err != nil || !grading.Monday(d).Equal(d) {
			return errors.New("grading review: -week is a Monday, YYYY-MM-DD")
		}
		w, err := (&grading.Jobs{DB: db}).Review(ctx, d)
		if err != nil {
			return err
		}
		if w == nil {
			fmt.Println("that week has been reviewed already")
			return nil
		}
		fmt.Printf("%d pairs", w.Pairs)
		if w.Agreement != nil {
			fmt.Printf("; rubric kappa %.3f [%.3f, %.3f]; grade kappa %.3f [%.3f, %.3f]; joint %.3f", w.Rubric, w.RubricLo, w.RubricHi,
				w.Grade, w.GradeLo, w.GradeHi, w.Joint)
		}
		fmt.Printf("\n%s\n", w.Alert)
		return nil
	case "check":
		from, err := time.Parse("2006-01-02", *since)
		var who []string
		for _, e := range strings.Split(*analysts, ",") {
			if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
				who = append(who, e)
			}
		}
		if err != nil || len(who) == 0 || len(tokenKey) == 0 {
			return errors.New("grading check: -since YYYY-MM-DD and -analysts, with the application secret")
		}
		rs, err := db.QueryContext(ctx, `SELECT q.id::text, EXISTS (SELECT 1 FROM pqr.v3_pair p WHERE p.run = $3 AND p.queue_id = q.id)
			FROM pqr.grade_queue q WHERE q.source = 'signer' AND q.state IN ('graded', 'superseded') AND q.graded_by = ANY($1) AND q.graded_at >= $2
			ORDER BY q.graded_at`, pq.StringArray(who), from, grading.Run)
		if err != nil {
			return err
		}
		defer rs.Close()
		key := grading.SampleKey(tokenKey)
		n, picked, wrong := 0, 0, 0
		for rs.Next() {
			var id string
			var in bool
			if err := rs.Scan(&id, &in); err != nil {
				return err
			}
			n++
			want := grading.Selected(key, id, grading.Rate)
			if want {
				picked++
			}
			if want != in {
				wrong++
				fmt.Printf("item %s: picked %v, in the run %v\n", id, want, in)
			}
		}
		if err := rs.Err(); err != nil {
			return err
		}
		rate := 0.0
		if n > 0 {
			rate = 100 * float64(picked) / float64(n)
		}
		fmt.Printf("%d analyst grades since %s; the key picks %d (%.1f%%); %d differ from the run\n", n, *since, picked, rate, wrong)
		if wrong > 0 {
			return fmt.Errorf("grading check: %d items differ", wrong)
		}
		return nil
	}
	return usage
}
