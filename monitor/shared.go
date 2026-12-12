package monitor

import (
	"context"
	"database/sql"
	"sort"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/residency"
)

// KindShared applies observations the other region's stack made (Stage 5
// plan, "Replication"): logical replication brings them into obs.observation
// and a replica trigger notes each in pqr.obs_inbox; this job, queued each
// minute with dispatch, records each against this stack's target, if it has
// one, and recomputes the target's state as ingest does.
const KindShared = "monitor_shared"

// ApplyShared applies up to n inbox entries.
func ApplyShared(ctx context.Context, db *sql.DB, n int, now time.Time) (applied int, err error) {
	err = service(ctx, db, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT id::text FROM pqr.obs_inbox ORDER BY received_at, id LIMIT $1 FOR UPDATE SKIP LOCKED`, n)
		if err != nil {
			return err
		}
		var ids []string
		for rs.Next() {
			var id string
			if err := rs.Scan(&id); err != nil {
				rs.Close()
				return err
			}
			ids = append(ids, id)
		}
		rs.Close()
		touched := map[int64]bool{}
		for _, id := range ids {
			var target sql.NullInt64
			if err := tx.QueryRowContext(ctx, `SELECT pqr.obs_apply($1)`, id).Scan(&target); err != nil {
				return err
			}
			if target.Valid {
				touched[target.Int64] = true
				applied++
			}
		}
		ts := make([]int64, 0, len(touched))
		for t := range touched {
			ts = append(ts, t)
		}
		sort.Slice(ts, func(i, j int) bool { return ts[i] < ts[j] })
		for _, t := range ts {
			if err := Recompute(ctx, tx, t, now); err != nil {
				return err
			}
		}
		return nil
	})
	return applied, err
}

func (d *Deps) shared(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
	for i := 0; i < 20; i++ { // at most 10,000 a minute
		n, err := ApplyShared(ctx, d.DB, 500, d.now())
		if err != nil || n == 0 {
			return err
		}
	}
	return nil
}

// KindResidencyGuard runs the residency guard every hour in each stack and
// reports the number of violations (metric ResidencyViolations, alarmed above
// zero), between the deploys that also run it (Stage 5 plan, "The residency
// guard"; SOC-31).
const KindResidencyGuard = "residency_guard"

func (d *Deps) residencyGuard(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
	v, err := residency.Violations(ctx, d.DB)
	if err != nil {
		return err
	}
	for _, x := range v {
		if d.Log != nil {
			d.Log.Error("residency violation", "problem", x.Problem, "detail", x.Detail)
		}
	}
	if d.Metric != nil {
		d.Metric(ctx, "ResidencyViolations", float64(len(v)))
	}
	return nil
}
