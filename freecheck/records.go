package freecheck

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/policy"
	"github.com/paymanprime/rating_pqc/probe/record"
)

// KindCheckRecord runs one handshake record through the offline checker
// (Stage 2 plan, "Which handshakes are recorded, and the storage").
const KindCheckRecord = "check_record"

// RecordCheckWithin is how soon every record must be checked.
const RecordCheckWithin = time.Hour

type recordArgs struct {
	Digest string `json:"digest"`
}

// Outcomes of a record check.
const (
	RecordVerified    = "verified"
	RecordFailed      = "failed"      // a capture bug, or a server that misbehaves in a way worth knowing about
	RecordUnsupported = "unsupported" // a suite or signature scheme this checker does not implement
)

// checkRecord reads the record named by its digest, checks the digest, the
// handshake and the claim, and stores the outcome. A failure raises the
// RecordCheckFailed metric, which alarms.
func (d *Deps) checkRecord(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	a, err := args[recordArgs](j)
	if err != nil {
		return err
	}
	var checked sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT checked_at FROM record_check WHERE digest = $1 FOR UPDATE`, a.Digest).Scan(&checked)
	if errors.Is(err, sql.ErrNoRows) || checked.Valid {
		return nil // purged with its check, or already checked
	}
	if err != nil {
		return err
	}
	outcome, detail := RecordVerified, ""
	b, err := d.Results.Get(ctx, record.Key(record.KindFree, a.Digest))
	switch {
	case err != nil && j.Attempt < 3:
		return err // a transient read error: the queue retries
	case err != nil:
		outcome, detail = RecordFailed, "record unreadable: "+err.Error()
	default:
		if rec, derr := record.Decode(b, a.Digest); derr != nil {
			outcome, detail = RecordFailed, derr.Error()
		} else if res, cerr := record.Check(rec); errors.Is(cerr, record.ErrUnsupported) {
			outcome, detail = RecordUnsupported, cerr.Error()
		} else if cerr != nil {
			outcome, detail = RecordFailed, cerr.Error()
		} else {
			detail = groupDetail(res)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE record_check SET checked_at = $2, outcome = $3, detail = $4 WHERE digest = $1`,
		a.Digest, d.now(), outcome, truncate(detail, 500)); err != nil {
		return err
	}
	if outcome == RecordFailed {
		d.log().Error("handshake record failed the checker", "digest", a.Digest, "detail", detail)
		d.metric(ctx, "RecordCheckFailed", 1)
	}
	return nil
}

func groupDetail(r *record.Result) string {
	s := "group " + hello.Group(r.Group).String()
	if r.Retried {
		s += " after a retry"
	}
	return s
}

// publishStage2Metrics adds the R0.1 metrics to the watchdog's: record checks
// (the alarm) and the distribution of P4 classes and drop findings across
// the last day's free checks (the dashboard).
func (d *Deps) publishStage2Metrics(ctx context.Context, tx *sql.Tx) error {
	now := d.now()
	var failed, overdue int
	if err := tx.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM record_check WHERE outcome = 'failed' AND checked_at > $1),
		(SELECT count(*) FROM record_check WHERE checked_at IS NULL AND noted_at < $2)`,
		now.Add(-time.Hour), now.Add(-RecordCheckWithin)).Scan(&failed, &overdue); err != nil {
		return err
	}
	d.metric(ctx, "RecordCheckFailuresLastHour", float64(failed))
	d.metric(ctx, "RecordsUncheckedAfterAnHour", float64(overdue))
	counts := map[string]int{}
	rows, err := tx.QueryContext(ctx, `SELECT 'P4.' || e.p4_class, count(*) FROM endpoint e JOIN free_check c ON c.id = e.check_id
		WHERE c.rendering_at > $1 AND e.p4_class IS NOT NULL GROUP BY 1
		UNION ALL SELECT 'Drop.' || e.drop_finding, count(*) FROM endpoint e JOIN free_check c ON c.id = e.check_id
		WHERE c.rendering_at > $1 AND e.drop_finding IS NOT NULL GROUP BY 1`, now.Add(-24*time.Hour))
	if err != nil {
		return err
	}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			rows.Close()
			return err
		}
		counts[k] = n
	}
	rows.Close()
	for _, c := range []policy.Class{policy.Required, policy.RetriesForPQ, policy.PrefersPQ, policy.ClientLed, policy.ClassicalFirst, policy.NoHybrid, policy.Inconclusive} {
		d.metric(ctx, "EndpointsLastDay.P4."+string(c), float64(counts["P4."+string(c)]))
	}
	for _, f := range []codecprobe.DropFinding{codecprobe.DropNone, codecprobe.DropSplit, codecprobe.DropPQLost, codecprobe.DropInconclusive, codecprobe.DropNotMeasured} {
		d.metric(ctx, "EndpointsLastDay.Drop."+string(f), float64(counts["Drop."+string(f)]))
	}
	return nil
}
