package ratings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/freecheck"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/store"
	"github.com/paymanprime/rating_pqc/tenancy"
	"github.com/paymanprime/rating_pqc/webhook"
)

// Job kinds.
const (
	KindRescore         = "rescore"          // one tenant and supplier
	KindRescoreSupplier = "rescore_supplier" // every tenant with the supplier: after a grade or a resolution (web/app)
	KindRescoreDaily    = "rescore_daily"    // every rating, once a day: freshness moves with time
	KindRescoreTenant   = "rescore_tenant"   // every supplier of one tenant: its profile changed (Stage 6)
	KindNotify          = "rating_notify"    // a changed triage class, mailed to the buyer
	KindEventPublished  = "event_published"  // a new watch-feed event: re-score everything; tell the webhooks
)

// Mailer sends one email.
type Mailer interface {
	Send(ctx context.Context, to string, e report.Email, tags map[string]string) (string, error)
}

// Deps is the ratings side of the worker.
type Deps struct {
	DB      *sql.DB // as pqr_app
	Mail    Mailer
	BaseURL string
	Bank    *evidence.Bank
	Method  *score.Method // tests: one method, no preview
	// Dates overrides the global flags' method 1.1 dates (tests).
	Dates *Schedule
	Now   func() time.Time
	Log   *slog.Logger
}

func (d *Deps) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *Deps) bank() *evidence.Bank {
	if d.Bank != nil {
		return d.Bank
	}
	return evidence.Default()
}

// Schedule is a coming method's notice period and the time it comes into
// force (Stage 5 plan, "Notice procedure"): global settings, admin flags
// method11_notice and method11_from. A zero time is not set.
type Schedule struct {
	Notice, From time.Time
}

// Previewing reports whether at falls in the notice period.
func (s Schedule) Previewing(at time.Time) bool {
	return !s.Notice.IsZero() && !s.From.IsZero() && !at.Before(s.Notice) && at.Before(s.From)
}

// InForce reports whether the method is in force at at.
func (s Schedule) InForce(at time.Time) bool { return !s.From.IsZero() && !at.Before(s.From) }

// ReadSchedule reads method 1.1's dates from the global flags.
func ReadSchedule(ctx context.Context, q store.Querier) (Schedule, error) {
	var s Schedule
	for _, f := range []struct {
		name string
		t    *time.Time
	}{{"method11_notice", &s.Notice}, {"method11_from", &s.From}} {
		var v *time.Time
		err := freecheck.Flag(ctx, q, f.name, &v)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return s, fmt.Errorf("ratings: flag %s: %w", f.name, err)
		}
		if v != nil {
			*f.t = v.UTC()
		}
	}
	if !s.Notice.IsZero() && !s.From.IsZero() && !s.Notice.Before(s.From) {
		return Schedule{}, errors.New("ratings: method11_notice must come before method11_from")
	}
	return s, nil
}

func (d *Deps) schedule(ctx context.Context, q store.Querier) (Schedule, error) {
	if d.Dates != nil {
		return *d.Dates, nil
	}
	return ReadSchedule(ctx, q)
}

// methodFor is the method a tenant's ratings use at a time, and the method
// previewed beside it, if any: 1.1 for every tenant once in force; before
// that 1.0 once the tenant's "method10" flag is on (R2), else 0.9; during
// 1.1's notice period, 1.1 is computed beside the method in force. A
// Deps.Method set in tests wins and previews nothing.
func (d *Deps) methodFor(ctx context.Context, tx *sql.Tx, tenant string, at time.Time) (score.Method, *Preview, error) {
	if d.Method != nil {
		return *d.Method, nil, nil
	}
	sch, err := d.schedule(ctx, tx)
	if err != nil {
		return score.Method{}, nil, err
	}
	if sch.InForce(at) {
		return score.Method11(), nil, nil
	}
	var on bool
	err = tx.QueryRowContext(ctx, `SELECT enabled FROM pqr.tenant_flag WHERE tenant_id = $1 AND flag = 'method10'`, tenant).Scan(&on)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return score.Method{}, nil, err
	}
	m := score.Method09()
	if on {
		m = score.Method10()
	}
	var pv *Preview
	if sch.Previewing(at) {
		pv = &Preview{Method: score.Method11(), From: sch.From}
	}
	return m, pv, nil
}

// Preview is a coming method, computed beside the one in force.
type Preview struct {
	Method score.Method
	From   time.Time
}

type pair struct {
	Tenant   string `json:"tenant"`
	Supplier string `json:"supplier"`
}

// SupplierArgs names the supplier whose ratings a KindRescoreSupplier job recomputes.
type SupplierArgs struct {
	Supplier string `json:"supplier"`
}

type supplierArgs = SupplierArgs

type notifyArgs struct {
	Tenant, Supplier, Rating, Name, From, To, Reason, Band string
	Score                                                  float64
}

// Register adds the ratings jobs, including monitoring's re-score request.
func (d *Deps) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindRescore] = jobq.Kind{Handler: d.rescore, Timeout: 2 * time.Minute}
	q.Kinds[KindRescoreSupplier] = jobq.Kind{Handler: d.rescoreSupplier, Timeout: time.Minute}
	q.Kinds[monitor.KindRescoreTarget] = jobq.Kind{Handler: d.rescoreTarget, Timeout: time.Minute}
	q.Kinds[KindRescoreDaily] = jobq.Kind{Handler: d.rescoreDaily, Timeout: 10 * time.Minute}
	q.Kinds[KindRescoreTenant] = jobq.Kind{Handler: d.rescoreTenant, Timeout: 5 * time.Minute}
	q.Kinds[KindNotify] = jobq.Kind{Handler: d.notify, Timeout: time.Minute, MaxAttempts: 6}
	q.Kinds[KindEventPublished] = jobq.Kind{Handler: d.eventPublished, Timeout: time.Minute}
	q.Kinds[KindMethodNotice] = jobq.Kind{Handler: d.methodNotice, Timeout: time.Minute, MaxAttempts: 6}
	q.Kinds[KindMethodLetter] = jobq.Kind{Handler: d.methodLetter, Timeout: time.Minute, MaxAttempts: 6}
}

func (d *Deps) log() *slog.Logger {
	if d.Log != nil {
		return d.Log
	}
	return slog.Default()
}

// EventArgs names a published event.
type EventArgs struct {
	Event string `json:"event"`
}

// PublishedEvent is event.published's data.
type PublishedEvent struct {
	ID        string     `json:"id"`
	Title     string     `json:"title"`
	Announced time.Time  `json:"announced"`
	Enforced  *time.Time `json:"enforced,omitempty"`
	Scope     []string   `json:"scope"`
	Source    string     `json:"source"`
}

func (d *Deps) eventPublished(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	var a EventArgs
	if err := json.Unmarshal(j.Args, &a); err != nil || a.Event == "" {
		return jobq.Permanent(errors.New("ratings: bad event arguments"))
	}
	if err := tenancy.Set(ctx, tx, tenancy.ServicePrincipal); err != nil {
		return err
	}
	var ev PublishedEvent
	var enforced sql.NullTime
	var scope string
	err := tx.QueryRowContext(ctx, `SELECT id, title, announced, enforced, array_to_string(scope, ','), source FROM pqr.event WHERE id = $1`, a.Event).
		Scan(&ev.ID, &ev.Title, &ev.Announced, &enforced, &scope, &ev.Source)
	if errors.Is(err, sql.ErrNoRows) {
		return jobq.Permanent(fmt.Errorf("ratings: no event %s", a.Event))
	}
	if err != nil {
		return err
	}
	if enforced.Valid {
		ev.Enforced = &enforced.Time
	}
	ev.Scope = strings.Split(scope, ",")
	if _, err := jobq.Insert(ctx, tx, KindRescoreDaily, "event:"+ev.ID, struct{}{}, time.Time{}); err != nil {
		return err
	}
	return webhook.PublishAll(ctx, tx, webhook.EventPublished, ev, d.now())
}

// Schedule queues the day's re-scoring, at 02:00 UTC.
func (d *Deps) Schedule(ctx context.Context) error {
	now := d.now().UTC()
	day := now.Truncate(24 * time.Hour)
	_, err := jobq.Insert(ctx, d.DB, KindRescoreDaily, day.Format("2006-01-02"), struct{}{}, day.Add(2*time.Hour))
	return err
}

// enqueue asks for one rating, coalescing requests within a minute.
func enqueue(ctx context.Context, q interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, tenant, supplier string, now time.Time) error {
	_, err := jobq.Insert(ctx, q, KindRescore, fmt.Sprintf("%s:%s:%d", tenant, supplier, now.Unix()/60), pair{tenant, supplier}, time.Time{})
	return err
}

func (d *Deps) rescore(ctx context.Context, _ *sql.Tx, j jobq.Job) error {
	var p pair
	if err := json.Unmarshal(j.Args, &p); err != nil {
		return jobq.Permanent(err)
	}
	return tenancy.Tx(ctx, d.DB, tenancy.ForTenant(p.Tenant), func(tx *sql.Tx) error {
		var on bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pqr.tenant_flag WHERE tenant_id = $1 AND flag = 'ratings' AND enabled)
			AND EXISTS (SELECT 1 FROM pqr.tenant_supplier WHERE tenant_id = $1 AND supplier_id = $2)`, p.Tenant, p.Supplier).Scan(&on)
		if err != nil || !on {
			return err // ratings off for the tenant, or the supplier left its list
		}
		// Microseconds, as the database keeps them: two ratings a second apart
		// (a grade, then a resolution) are two snapshots.
		_, err = Rate(ctx, tx, d, p.Tenant, p.Supplier, d.now().Truncate(time.Microsecond))
		return err
	})
}

func (d *Deps) rescoreSupplier(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	var a supplierArgs
	if err := json.Unmarshal(j.Args, &a); err != nil {
		return jobq.Permanent(err)
	}
	if err := tenancy.Set(ctx, tx, tenancy.ServicePrincipal); err != nil {
		return err
	}
	ts, err := queryStrings(ctx, tx, `SELECT tenant_id::text FROM pqr.supplier_tenants($1)`, a.Supplier)
	if err != nil {
		return err
	}
	for _, t := range ts {
		if err := enqueue(ctx, tx, t, a.Supplier, d.now()); err != nil {
			return err
		}
	}
	return nil
}

func (d *Deps) rescoreTarget(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	var a monitor.RescoreArgs
	if err := json.Unmarshal(j.Args, &a); err != nil {
		return jobq.Permanent(err)
	}
	if err := tenancy.Set(ctx, tx, tenancy.ServicePrincipal); err != nil {
		return err
	}
	rs, err := tx.QueryContext(ctx, `SELECT tenant_id::text, supplier_id::text FROM pqr.target_tenants($1)`, a.Target)
	if err != nil {
		return err
	}
	var ps []pair
	for rs.Next() {
		var p pair
		if err := rs.Scan(&p.Tenant, &p.Supplier); err != nil {
			rs.Close()
			return err
		}
		ps = append(ps, p)
	}
	rs.Close()
	for _, p := range ps {
		if err := enqueue(ctx, tx, p.Tenant, p.Supplier, d.now()); err != nil {
			return err
		}
	}
	return nil
}

func (d *Deps) rescoreDaily(ctx context.Context, tx *sql.Tx, _ jobq.Job) error {
	if err := tenancy.Set(ctx, tx, tenancy.ServicePrincipal); err != nil {
		return err
	}
	tenants, err := queryStrings(ctx, tx, `SELECT tenant_id::text FROM pqr.tenants_with('ratings')`)
	if err != nil {
		return err
	}
	for _, t := range tenants {
		var sups []string
		err := tenancy.Tx(ctx, d.DB, tenancy.ForTenant(t), func(ttx *sql.Tx) error {
			var err error
			sups, err = queryStrings(ctx, ttx, `SELECT supplier_id::text FROM pqr.tenant_supplier WHERE tenant_id = $1 ORDER BY supplier_id`, t)
			return err
		})
		if err != nil {
			return err
		}
		for _, s := range sups {
			if err := enqueue(ctx, tx, t, s, d.now()); err != nil {
				return err
			}
		}
	}
	return nil
}

// RescoreTenant asks for every supplier of a tenant to be re-scored, in the
// caller's transaction: a custom profile was activated (Stage 6, within 4
// hours; the queue usually does it in minutes).
func RescoreTenant(ctx context.Context, tx *sql.Tx, tenant string) error {
	_, err := jobq.Insert(ctx, tx, KindRescoreTenant, fmt.Sprintf("%s:%d", tenant, time.Now().Unix()/60), struct {
		Tenant string `json:"tenant"`
	}{tenant}, time.Time{})
	return err
}

func (d *Deps) rescoreTenant(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	var a struct {
		Tenant string `json:"tenant"`
	}
	if err := json.Unmarshal(j.Args, &a); err != nil || a.Tenant == "" {
		return jobq.Permanent(errors.New("ratings: bad tenant re-score arguments"))
	}
	var sups []string
	err := tenancy.Tx(ctx, d.DB, tenancy.ForTenant(a.Tenant), func(ttx *sql.Tx) error {
		var err error
		sups, err = queryStrings(ctx, ttx, `SELECT supplier_id::text FROM pqr.tenant_supplier WHERE tenant_id = $1 ORDER BY supplier_id`, a.Tenant)
		return err
	})
	if err != nil {
		return err
	}
	for _, s := range sups {
		if err := enqueue(ctx, tx, a.Tenant, s, d.now()); err != nil {
			return err
		}
	}
	return nil
}

// MethodAt is the method a tenant's ratings use at a time (the preview of a
// custom profile runs under it).
func (d *Deps) MethodAt(ctx context.Context, tx *sql.Tx, tenant string, at time.Time) (score.Method, error) {
	m, _, err := d.methodFor(ctx, tx, tenant, at)
	return m, err
}

// ClassName names the triage classes in the buyer's mail.
var ClassName = map[string]string{"T0": "dated break", "T1": "harvest exposure", "T2": "unverified critical", "T3": "roadmap gap", "T4": "monitor"}

func (d *Deps) notify(ctx context.Context, _ *sql.Tx, j jobq.Job) error {
	var a notifyArgs
	if err := json.Unmarshal(j.Args, &a); err != nil {
		return jobq.Permanent(err)
	}
	if d.Mail == nil {
		return nil
	}
	var to []string
	err := tenancy.Tx(ctx, d.DB, tenancy.ForTenant(a.Tenant), func(tx *sql.Tx) error {
		var err error
		to, err = queryStrings(ctx, tx, `SELECT email FROM pqr.tenant_recipients()`)
		return err
	})
	if err != nil {
		return err
	}
	reason := ""
	if a.Reason != "" {
		reason = "\nWhy: " + a.Reason + "\n"
	}
	e := report.Email{
		Subject: fmt.Sprintf("%s moved from %s to %s (%s)", a.Name, a.From, a.To, ClassName[a.To]),
		Text: fmt.Sprintf(`%s's triage class changed from %s (%s) to %s (%s).
%s
Band %s, score %.1f.

The supplier's file: %s/app/suppliers/%s

You receive this because you are an owner or analyst of your organisation's account.
`, a.Name, a.From, ClassName[a.From], a.To, ClassName[a.To], reason, a.Band, a.Score, d.BaseURL, a.Supplier),
	}
	for _, addr := range to {
		if _, err := d.Mail.Send(ctx, addr, e, map[string]string{"kind": "triage", "rating": a.Rating}); err != nil {
			return err
		}
	}
	return nil
}

func queryStrings(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, query string, args ...any) ([]string, error) {
	rs, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []string
	for rs.Next() {
		var s string
		if err := rs.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rs.Err()
}
