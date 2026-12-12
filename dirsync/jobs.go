package dirsync

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// The worker's jobs: the poll of the broker's events every minute, and the
// nightly comparison of each directory with the broker's listing (also run
// once when a directory is linked, which seeds the mirror).
const (
	KindPoll    = "dsync_poll"
	KindCompare = "dsync_compare"
)

// MaxPages is the most event pages one poll reads; the next minute's poll
// goes on from there.
const MaxPages = 20

// KeepEvents is how long applied event IDs are kept to recognise repeats.
const KeepEvents = 30 * 24 * time.Hour

type Jobs struct {
	DB     *sql.DB
	Broker *Broker
	Now    func() time.Time
	Metric func(ctx context.Context, name string, v float64)
	Log    *slog.Logger
}

func (j *Jobs) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

func (j *Jobs) log() *slog.Logger {
	if j.Log != nil {
		return j.Log
	}
	return slog.Default()
}

func (j *Jobs) metric(ctx context.Context, name string, v float64) {
	if j.Metric != nil {
		j.Metric(ctx, name, v)
	}
}

func (j *Jobs) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindPoll] = jobq.Kind{Handler: j.poll, Timeout: 5 * time.Minute, MaxAttempts: 1}
	q.Kinds[KindCompare] = jobq.Kind{Handler: j.compare, Timeout: 30 * time.Minute}
}

// Schedule queues this minute's poll and tonight's comparison.
func (j *Jobs) Schedule(ctx context.Context) error {
	if j.Broker == nil {
		return nil
	}
	now := j.now().UTC()
	if _, err := jobq.Insert(ctx, j.DB, KindPoll, now.Format("2006-01-02T15:04"), struct{}{}, now); err != nil {
		return err
	}
	_, err := jobq.Insert(ctx, j.DB, KindCompare, now.Format("2006-01-02"), CompareArgs{}, now.Truncate(24*time.Hour).Add(2*time.Hour+30*time.Minute))
	return err
}

// QueueSeed asks for a directory's first comparison now: the events before
// it was linked went past the cursor, so the listing seeds the mirror.
func QueueSeed(ctx context.Context, tx *sql.Tx, tenant string, at time.Time) error {
	_, err := jobq.Insert(ctx, tx, KindCompare, "seed:"+tenant+":"+at.UTC().Format(time.RFC3339), CompareArgs{Tenant: tenant, Seed: true}, time.Time{})
	return err
}

func (j *Jobs) poll(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
	_, err := j.Poll(ctx)
	return err
}

type route struct{ tenant, org string }

// PollReport is what one poll did.
type PollReport struct {
	Pages, Events, Skipped, Failed int
	Tenants                        map[string]Report
}

// Poll reads the events after the cursor, applies each tenant's in one
// transaction per page, and then moves the cursor. A failure before the
// cursor moves is read again; events already applied are skipped by ID.
func (j *Jobs) Poll(ctx context.Context) (PollReport, error) {
	rep := PollReport{Tenants: map[string]Report{}}
	if j.Broker == nil {
		return rep, errors.New("dirsync: no broker")
	}
	var after string
	routes := map[string]route{}
	err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT after FROM pqr.dsync_cursor`).Scan(&after); err != nil {
			return err
		}
		return scanAll(ctx, tx, `SELECT directory_id, tenant_id::text, organization_id FROM pqr.dsync_routes()`, nil, func(rs *sql.Rows) error {
			var d string
			var r route
			err := rs.Scan(&d, &r.tenant, &r.org)
			routes[d] = r
			return err
		})
	})
	if err != nil {
		return rep, err
	}
	held := 0
	for page := 0; page < MaxPages; page++ {
		evs, next, err := j.Broker.Events(ctx, after)
		if err != nil {
			j.metric(ctx, "DsyncPollErrors", 1)
			return rep, err
		}
		rep.Pages++
		byTenant := map[string][]Event{}
		for _, e := range evs {
			if strings.HasPrefix(e.Type, "malformed: ") {
				j.log().Warn("dsync: an event we cannot read; skipped", "event", e.ID, "why", e.Type)
				rep.Skipped++
				continue
			}
			r, ok := routes[e.Directory]
			if !ok {
				rep.Skipped++ // another environment's tenant, or a directory nobody linked
				continue
			}
			if e.Org != "" && e.Org != r.org {
				j.log().Warn("dsync: an event for a directory under another organization; skipped", "event", e.ID, "directory", e.Directory)
				rep.Skipped++
				continue
			}
			byTenant[r.tenant] = append(byTenant[r.tenant], e)
		}
		tenants := make([]string, 0, len(byTenant))
		for t := range byTenant {
			tenants = append(tenants, t)
		}
		sort.Strings(tenants)
		for _, t := range tenants {
			r, err := j.applyTenant(ctx, t, byTenant[t])
			if err != nil {
				// Once more, then on: one tenant's failure must not stop the
				// others. Tonight's comparison repairs what was missed.
				if r, err = j.applyTenant(ctx, t, byTenant[t]); err != nil {
					j.log().Error("dsync: a tenant's events failed; tonight's comparison repairs them", "tenant", t, "err", err)
					rep.Failed++
					continue
				}
			}
			rep.Events += r.Events
			held += r.Held
			agg := rep.Tenants[t]
			agg.Events += r.Events
			agg.Provisioned += r.Provisioned
			agg.Changed += r.Changed
			agg.Removed += r.Removed
			agg.Held += r.Held
			agg.Paused = agg.Paused || r.Paused
			rep.Tenants[t] = agg
			if r.Paused {
				j.log().Error("dsync: removals paused: more than a fifth of a tenant's users at once", "tenant", t, "held", r.Held)
			}
		}
		n := len(evs)
		if err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE pqr.dsync_cursor SET after = $1, polled_at = $2, applied = applied + $3`, next, j.now(), n)
			return err
		}); err != nil {
			return rep, err
		}
		after = next
		if n < PageSize {
			break
		}
	}
	j.metric(ctx, "DsyncPolls", 1)
	j.metric(ctx, "DsyncEventsApplied", float64(rep.Events))
	j.metric(ctx, "DsyncTenantFailures", float64(rep.Failed))
	paused, err := j.pausedCount(ctx)
	if err != nil {
		return rep, err
	}
	j.metric(ctx, "DsyncPaused", float64(paused))
	return rep, nil
}

func (j *Jobs) applyTenant(ctx context.Context, tenant string, evs []Event) (Report, error) {
	var rep Report
	err := tenancy.Tx(ctx, j.DB, Principal(tenant), func(tx *sql.Tx) error {
		l, err := Load(ctx, tx, tenant)
		if err != nil {
			return err
		}
		ids := make([]string, len(evs))
		for i, e := range evs {
			ids[i] = e.ID
		}
		if err := l.MarkDone(ctx, tx, ids); err != nil {
			return err
		}
		for _, e := range evs {
			if err := l.T.Apply(e); err != nil {
				j.log().Warn("dsync: a malformed event; skipped", "tenant", tenant, "event", e.ID, "err", err)
			}
		}
		rep, err = l.Save(ctx, tx, SaveOptions{Directory: true, Now: j.now()})
		return err
	})
	return rep, err
}

// pausedCount is the number of directories holding removals, everywhere.
func (j *Jobs) pausedCount(ctx context.Context) (int, error) {
	n := 0
	err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM pqr.dsync_paused()`).Scan(&n)
	})
	return n, err
}

// CompareArgs: one tenant (when linked: Seed) or every linked directory.
type CompareArgs struct {
	Tenant string `json:"tenant,omitempty"`
	Seed   bool   `json:"seed,omitempty"`
}

func (j *Jobs) compare(ctx context.Context, _ *sql.Tx, job jobq.Job) error {
	var a CompareArgs
	if len(job.Args) > 0 {
		if err := json.Unmarshal(job.Args, &a); err != nil {
			return jobq.Permanent(err)
		}
	}
	_, err := j.Compare(ctx, a)
	return err
}

// CompareReport is one tenant's comparison.
type CompareReport struct {
	Tenant      string `json:"tenant"`
	Differences int    `json:"differences"`
	Nights      int    `json:"nights"` // nights running with differences
	Report
}

// Compare lists each linked directory through the broker and repairs the
// mirror where it differs. A difference on two nights running means events
// are being lost: the metric DsyncDriftNights pages on call.
func (j *Jobs) Compare(ctx context.Context, a CompareArgs) ([]CompareReport, error) {
	if j.Broker == nil {
		return nil, errors.New("dirsync: no broker")
	}
	type dir struct{ tenant, id string }
	var dirs []dir
	err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		return scanAll(ctx, tx, `SELECT tenant_id::text, directory_id FROM pqr.dsync_routes()`, nil, func(rs *sql.Rows) error {
			var d dir
			err := rs.Scan(&d.tenant, &d.id)
			if a.Tenant == "" || a.Tenant == d.tenant {
				dirs = append(dirs, d)
			}
			return err
		})
	})
	if err != nil {
		return nil, err
	}
	var out []CompareReport
	worst, failed := 0, 0
	for _, d := range dirs {
		listing, err := j.Broker.List(ctx, d.id)
		if err != nil {
			j.log().Error("dsync: listing a directory failed", "tenant", d.tenant, "err", err)
			failed++
			continue
		}
		at := j.now().UTC()
		cr := CompareReport{Tenant: d.tenant}
		err = tenancy.Tx(ctx, j.DB, Principal(d.tenant), func(tx *sql.Tx) error {
			l, err := Load(ctx, tx, d.tenant)
			if err != nil {
				return err
			}
			prefix := "compare:" + at.Format("20060102T150405")
			evs := l.T.Compare(listing, at, prefix)
			cr.Differences = len(evs)
			for _, e := range evs {
				if err := l.T.Apply(e); err != nil {
					return err
				}
			}
			if cr.Report, err = l.Save(ctx, tx, SaveOptions{Directory: true, Now: at}); err != nil {
				return err
			}
			if cr.Differences > 0 && !a.Seed {
				if err := tenancy.Audit(ctx, tx, Principal(d.tenant), "dsync.drift", "directory:"+l.Directory,
					fmt.Sprintf("%d differences from the directory's listing repaired", cr.Differences)); err != nil {
					return err
				}
			}
			q := `UPDATE pqr.dsync_directory SET drift_checked_at = $2, drift_last = $3,
				drift_nights = CASE WHEN $3 > 0 THEN drift_nights + 1 ELSE 0 END WHERE tenant_id = $1 RETURNING drift_nights`
			if a.Seed {
				q = `UPDATE pqr.dsync_directory SET drift_checked_at = $2 WHERE tenant_id = $1 AND $3 >= 0 RETURNING drift_nights`
			}
			if err := tx.QueryRowContext(ctx, q, d.tenant, at, cr.Differences).Scan(&cr.Nights); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `DELETE FROM pqr.dsync_event WHERE tenant_id = $1 AND applied_at < $2`, d.tenant, at.Add(-KeepEvents))
			return err
		})
		if err != nil {
			j.log().Error("dsync: comparing a directory failed", "tenant", d.tenant, "err", err)
			failed++
			continue
		}
		if cr.Nights > worst {
			worst = cr.Nights
		}
		out = append(out, cr)
	}
	if !a.Seed {
		j.metric(ctx, "DsyncDriftNights", float64(worst))
		j.metric(ctx, "DsyncCompareFailures", float64(failed))
	}
	if failed > 0 && len(out) == 0 {
		return out, fmt.Errorf("dirsync: %d directories could not be compared", failed)
	}
	return out, nil
}
