package profileadmin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Jobs runs the preview: a ready version scored over the tenant's own
// portfolio beside the published profile it was derived from, under the
// method the tenant's ratings use, with the same draws (plan, "The
// preview"). It takes seconds for an Enterprise portfolio.
type Jobs struct {
	DB *sql.DB
	// Method is the method the tenant's ratings use now (ratings.Deps.MethodAt).
	Method func(ctx context.Context, tx *sql.Tx, tenant string, at time.Time) (score.Method, error)
	Now    func() time.Time
	Log    *slog.Logger
}

func (j *Jobs) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

// Register adds the preview to the queue.
func (j *Jobs) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindPreview] = jobq.Kind{Handler: j.preview, Timeout: 10 * time.Minute}
}

func (j *Jobs) preview(ctx context.Context, _ *sql.Tx, job jobq.Job) error {
	var a PreviewArgs
	if err := json.Unmarshal(job.Args, &a); err != nil || a.Tenant == "" || a.ID == "" {
		return jobq.Permanent(errors.New("profileadmin: bad preview arguments"))
	}
	return tenancy.Tx(ctx, j.DB, tenancy.ForTenant(a.Tenant), func(tx *sql.Tx) error {
		pv, hash, err := Preview1(ctx, tx, a.Tenant, a.ID, j.Method, j.now())
		if err != nil || pv == nil {
			return err
		}
		b, err := json.Marshal(pv)
		if err != nil {
			return err
		}
		// Stored only over the body it was computed for: an edit meanwhile
		// queued a preview of its own.
		_, err = tx.ExecContext(ctx, `UPDATE pqr.custom_profile SET preview = $3, previewed_at = now()
			WHERE id = $1 AND hash = $2 AND state = 'ready'`, a.ID, hash, b)
		return err
	})
}

// Preview1 computes one version's preview in a transaction acting for the
// tenant. It returns nil for a version that is no longer ready.
func Preview1(ctx context.Context, tx *sql.Tx, tenant, id string,
	method func(ctx context.Context, tx *sql.Tx, tenant string, at time.Time) (score.Method, error), now time.Time) (*Preview, string, error) {
	var body []byte
	var base, hash, state string
	err := tx.QueryRowContext(ctx, `SELECT body, base, hash, state FROM pqr.custom_profile WHERE id = $1 AND tenant_id = $2`, id, tenant).
		Scan(&body, &base, &hash, &state)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && state != "ready") {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	custom, err := score.LoadProfile(body)
	if err != nil {
		return nil, "", err
	}
	bp, err := score.LookupProfile(base)
	if err != nil {
		return nil, "", err
	}
	m := score.Method11()
	if method != nil {
		if m, err = method(ctx, tx, tenant, now); err != nil {
			return nil, "", err
		}
	}
	// The latest rating's snapshot of every supplier on the list.
	rs, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (r.supplier_id) r.supplier_id::text, coalesce(NULLIF(ts.label, ''), s.name), rs.body
		FROM pqr.rating r JOIN pqr.rating_snapshot rs ON rs.id = r.snapshot
		JOIN pqr.tenant_supplier ts ON ts.tenant_id = r.tenant_id AND ts.supplier_id = r.supplier_id
		JOIN pqr.supplier s ON s.id = r.supplier_id
		WHERE r.tenant_id = $1 ORDER BY r.supplier_id, r.computed_at DESC`, tenant)
	if err != nil {
		return nil, "", err
	}
	defer rs.Close()
	var snaps []score.Snapshot
	names := map[string]string{}
	for rs.Next() {
		var sup, name string
		var b []byte
		if err := rs.Scan(&sup, &name, &b); err != nil {
			return nil, "", err
		}
		var sn score.Snapshot
		if err := json.Unmarshal(b, &sn); err != nil {
			return nil, "", err
		}
		sn.ID = sup
		names[sup] = name
		snaps = append(snaps, sn)
	}
	if err := rs.Err(); err != nil {
		return nil, "", err
	}
	start := time.Now()
	pv, err := Run(snaps, bp, custom, m)
	if err != nil {
		return nil, "", err
	}
	pv.Seconds = time.Since(start).Seconds()
	for i := range pv.Movers {
		pv.Movers[i].Name = names[pv.Movers[i].Supplier]
	}
	return pv, hash, nil
}

// Body is a profile file as a buyer edits it: the published base with the
// name and version taken out, so that the editor shows only levels.
func Body(p *score.Profile) ([]byte, error) {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	return b, nil
}

// Short is the part of a custom profile's name after custom/<tenant>/.
func Short(name string) string {
	i := strings.LastIndex(name, "/")
	return name[i+1:]
}
