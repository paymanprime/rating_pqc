package grading

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// KindWeek is the weekly review, queued each Monday (UTC) for the week
// before.
const KindWeek = "grading_week"

// Jobs runs the weekly review in the worker.
type Jobs struct {
	DB *sql.DB
	// Alert sends the review to the signer when it raises an alert; nil
	// leaves the alert in grading_week and the metric.
	Alert  func(ctx context.Context, subject, body string) error
	Metric func(ctx context.Context, name string, v float64)
	Now    func() time.Time
	Log    *slog.Logger
}

type weekArgs struct {
	Week string `json:"week"`
}

func (j *Jobs) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

// Register adds the weekly review.
func (j *Jobs) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindWeek] = jobq.Kind{Handler: j.run, Timeout: 5 * time.Minute, MaxAttempts: 3}
}

// Monday is the Monday (UTC, 00:00) of t's week.
func Monday(t time.Time) time.Time {
	t = t.UTC()
	d := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	return d.AddDate(0, 0, -((int(d.Weekday()) + 6) % 7))
}

// Schedule queues this week's review (of the week before), once.
func (j *Jobs) Schedule(ctx context.Context) error {
	w := Monday(j.now()).Format("2006-01-02")
	_, err := jobq.Insert(ctx, j.DB, KindWeek, w, weekArgs{Week: w}, time.Time{})
	return err
}

func (j *Jobs) run(ctx context.Context, _ *sql.Tx, job jobq.Job) error {
	var a weekArgs
	if err := json.Unmarshal(job.Args, &a); err != nil {
		return jobq.Permanent(err)
	}
	monday, err := time.Parse("2006-01-02", a.Week)
	if err != nil {
		return jobq.Permanent(err)
	}
	_, err = j.Review(ctx, monday)
	return err
}

// Review judges the pairs second-graded before monday and not yet counted,
// once per Monday: it records the week, counts the pairs (unless there are
// too few, which are pooled with the next week), and reports.
func (j *Jobs) Review(ctx context.Context, monday time.Time) (*Weekly, error) {
	var w Weekly
	done := false
	err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pqr.grading_week WHERE week = $1`, monday).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			done = true
			return nil
		}
		rs, err := tx.QueryContext(ctx, `SELECT pair_id::text, first_rubric, first_grade, first_by, second_rubric, second_grade, second_by
			FROM pqr.double_grade_pairs($1)`, monday)
		if err != nil {
			return err
		}
		var pairs []Pair
		var ids []string
		for rs.Next() {
			var p Pair
			if err := rs.Scan(&p.ID, &p.Rubric1, &p.Grade1, &p.FirstBy, &p.Rubric2, &p.Grade2, &p.SecondBy); err != nil {
				rs.Close()
				return err
			}
			pairs, ids = append(pairs, p), append(ids, p.ID)
		}
		rs.Close()
		if err := rs.Err(); err != nil {
			return err
		}
		w, err = Review(pairs, uint64(monday.Unix()))
		if err != nil {
			return err
		}
		pooled := w.Agreement == nil
		var kr, rlo, rhi, kg, glo, ghi, kj any
		full := 0
		if !pooled {
			kr, rlo, rhi, kg, glo, ghi, kj = w.Rubric, w.RubricLo, w.RubricHi, w.Grade, w.GradeLo, w.GradeHi, w.Joint
			full = len(w.FullLevelApart)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.grading_week (week, pairs, pooled, kappa_rubric, rubric_lo, rubric_hi, kappa_grade, grade_lo,
				grade_hi, kappa_joint, full_level_apart, alert) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			monday, w.Pairs, pooled, kr, rlo, rhi, kg, glo, ghi, kj, full, w.Alert); err != nil {
			return err
		}
		if !pooled {
			if _, err := tx.ExecContext(ctx, `UPDATE pqr.v3_pair SET reviewed_week = $1 WHERE id = ANY($2::uuid[])`, monday, pq.StringArray(ids)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil || done {
		return nil, err
	}
	j.report(ctx, monday, &w)
	return &w, nil
}

func (j *Jobs) report(ctx context.Context, monday time.Time, w *Weekly) {
	if j.Metric != nil {
		j.Metric(ctx, "GradingPairs", float64(w.Pairs))
		if w.Agreement != nil {
			j.Metric(ctx, "GradingKappaRubric", w.Rubric)
			j.Metric(ctx, "GradingKappaGrade", w.Grade)
		}
		alert := 0.0
		if w.Agreement != nil && w.Alert != "" {
			alert = 1
		}
		j.Metric(ctx, "GradingAlert", alert)
	}
	if j.Log != nil {
		j.Log.Info("double grading: weekly review", "week", monday.Format("2006-01-02"), "pairs", w.Pairs, "alert", w.Alert)
	}
	if w.Agreement == nil || w.Alert == "" || j.Alert == nil {
		return
	}
	body := fmt.Sprintf("Double grading, the week to %s: %d pairs.\n\nRubric levels: kappa %.3f (95%% interval %.3f to %.3f)\nGrades: kappa %.3f (%.3f to %.3f)\nJoint scale (V3's): %.3f\n\n%s\n",
		monday.AddDate(0, 0, -1).Format("Mon 2 Jan 2006"), w.Pairs, w.Rubric, w.RubricLo, w.RubricHi, w.Grade, w.GradeLo, w.GradeHi, w.Joint, w.Alert)
	for _, p := range w.FullLevelApart {
		body += fmt.Sprintf("\nA full level apart: pair %s, rubric %g (%s) and %g (%s)", p.ID, p.Rubric1, p.FirstBy, p.Rubric2, p.SecondBy)
	}
	if err := j.Alert(ctx, "Double grading: "+w.Alert, body); err != nil && j.Log != nil {
		j.Log.Error("double grading: alert", "err", err)
	}
}
