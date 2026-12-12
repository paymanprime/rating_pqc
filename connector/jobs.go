package connector

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/store"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// KindSync is one pass of one connector: read the vendor list, match, write
// what changed. Each connector of a tenant whose flag "connector" is on is
// queued once an hour, and on demand from the settings page; none runs
// while the global switch (flag "connectors") is off.
const KindSync = "connector_sync"

// Jobs runs the connectors in the worker.
type Jobs struct {
	DB *sql.DB
	// Key opens client secrets: SealKey of the application secret's token
	// key, as the web service seals them.
	Key []byte
	// HTTP reaches the buyers' instances; in production webhook.Client(),
	// which refuses our own and special-purpose addresses after resolution.
	HTTP  *http.Client
	On    func(context.Context) (bool, error)
	Every time.Duration // default an hour
	Now   func() time.Time
	Sleep func(time.Duration) // tests count instead of sleeping
	Log   *slog.Logger
	// TokenPath is the OAuth endpoint under an instance's address.
	TokenPath string // default /oauth_token.do
}

type syncArgs struct {
	Connector string `json:"connector"`
	Tenant    string `json:"tenant"`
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

// Register adds the connector's job.
func (j *Jobs) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindSync] = jobq.Kind{Handler: j.run, Timeout: 55 * time.Minute, MaxAttempts: 1}
}

func (j *Jobs) on(ctx context.Context) (bool, error) {
	if j.On == nil {
		return true, nil
	}
	return j.On(ctx)
}

// Schedule queues this period's pass of every enabled connector.
func (j *Jobs) Schedule(ctx context.Context) error {
	if on, err := j.on(ctx); err != nil || !on {
		return err
	}
	every := j.Every
	if every <= 0 {
		every = time.Hour
	}
	slot := j.now().UTC().Truncate(every).Format(time.RFC3339)
	return tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT id::text, tenant_id::text FROM pqr.connector WHERE disabled_at IS NULL ORDER BY id`)
		if err != nil {
			return err
		}
		var due []syncArgs
		for rs.Next() {
			var a syncArgs
			if err := rs.Scan(&a.Connector, &a.Tenant); err != nil {
				rs.Close()
				return err
			}
			due = append(due, a)
		}
		rs.Close()
		for _, a := range due {
			if _, err := jobq.Insert(ctx, tx, KindSync, a.Connector+":"+slot, a, time.Time{}); err != nil {
				return err
			}
		}
		return rs.Err()
	})
}

// Enqueue queues a pass now (the settings page), at most one a minute.
func Enqueue(ctx context.Context, q store.Querier, connector, tenant string, now time.Time) error {
	_, err := jobq.Insert(ctx, q, KindSync, connector+":now:"+now.UTC().Truncate(time.Minute).Format(time.RFC3339),
		syncArgs{Connector: connector, Tenant: tenant}, time.Time{})
	return err
}

// vendorRow is a connector_vendor row.
type vendorRow struct {
	ID, Name, Website, State, Supplier, MatchedBy, Error string
	Applied                                              int64
	Keys                                                 []string
	changed                                              bool
}

// input is what a pass reads from the database, as the tenant.
type input struct {
	base, clientID, source string
	sealed                 []byte
	mapping                Mapping
	domains                map[string][]string // supplier -> domains
	ratings                map[string]Rating   // supplier -> latest
	items                  map[string][]Item   // supplier -> open items
	vendors                map[string]*vendorRow
}

// Result is a pass's outcome, as the settings page shows it.
type Result struct {
	Read, Total, Matched, Review, Parked, Written int
	Err                                           error
}

func (j *Jobs) run(ctx context.Context, _ *sql.Tx, job jobq.Job) error {
	var a syncArgs
	if err := json.Unmarshal(job.Args, &a); err != nil {
		return jobq.Permanent(err)
	}
	if on, err := j.on(ctx); err != nil || !on {
		return err
	}
	_, err := j.Sync(ctx, a.Connector, a.Tenant)
	return err
}

// Sync runs one pass of a connector. A failure that is the instance's (it
// cannot be reached, refuses the credentials, or keeps failing) is recorded
// on the connector, and the next pass starts again; only a database error is
// returned.
func (j *Jobs) Sync(ctx context.Context, connector, tenant string) (Result, error) {
	in, err := j.load(ctx, connector, tenant)
	if err != nil || in == nil {
		return Result{}, err
	}
	res := j.pass(ctx, connector, tenant, in)
	return res, j.save(ctx, connector, tenant, in, res)
}

func (j *Jobs) load(ctx context.Context, connector, tenant string) (*input, error) {
	in := &input{domains: map[string][]string{}, ratings: map[string]Rating{}, items: map[string][]Item{}, vendors: map[string]*vendorRow{}}
	found := false
	err := tenancy.Tx(ctx, j.DB, tenancy.ForTenant(tenant), func(tx *sql.Tx) error {
		var mapping []byte
		var disabled sql.NullTime
		err := tx.QueryRowContext(ctx, `SELECT base_url, client_id, secret, mapping, source, disabled_at FROM pqr.connector WHERE id = $1 AND tenant_id = $2`,
			connector, tenant).Scan(&in.base, &in.clientID, &in.sealed, &mapping, &in.source, &disabled)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && disabled.Valid) {
			return nil // removed or disabled since it was queued
		}
		if err != nil {
			return err
		}
		var on bool
		if err := tx.QueryRowContext(ctx, `SELECT coalesce((SELECT enabled FROM pqr.tenant_flag WHERE tenant_id = $1 AND flag = 'connector'), false)`,
			tenant).Scan(&on); err != nil || !on {
			return err // the tenant's flag is off: nothing to do
		}
		found = true
		var m Mapping
		if err := json.Unmarshal(mapping, &m); err != nil {
			return err
		}
		in.mapping = m.Merge()
		q := func(query string, f func(*sql.Rows) error) error {
			rs, err := tx.QueryContext(ctx, query, tenant)
			if err != nil {
				return err
			}
			defer rs.Close()
			for rs.Next() {
				if err := f(rs); err != nil {
					return err
				}
			}
			return rs.Err()
		}
		if err := q(`SELECT s.id::text, s.domain FROM pqr.tenant_supplier ts JOIN pqr.supplier s ON s.id = ts.supplier_id WHERE ts.tenant_id = $1`,
			func(r *sql.Rows) error {
				var id, domain string
				if err := r.Scan(&id, &domain); err != nil {
					return err
				}
				in.domains[id] = append(in.domains[id], domain)
				return nil
			}); err != nil {
			return err
		}
		if err := q(`SELECT DISTINCT ON (supplier_id) supplier_id::text, (extract(epoch FROM computed_at) * 1000000)::bigint, score::float8, band,
				triage_class, method, profile, as_of, findings
			FROM pqr.rating WHERE tenant_id = $1 ORDER BY supplier_id, computed_at DESC`, func(r *sql.Rows) error {
			var rt Rating
			var findings []byte
			if err := r.Scan(&rt.Supplier, &rt.Seq, &rt.Score, &rt.Band, &rt.Triage, &rt.Method, &rt.Profile, &rt.AsOf, &findings); err != nil {
				return err
			}
			in.ratings[rt.Supplier] = rt
			var fs []score.Finding
			_ = json.Unmarshal(findings, &fs)
			for _, f := range fs {
				in.items[rt.Supplier] = append(in.items[rt.Supplier], Item{Kind: "finding", Code: f.Code, Ref: f.Ref, Detail: f.Detail})
			}
			return nil
		}); err != nil {
			return err
		}
		if err := q(`SELECT supplier_id::text FROM pqr.campaign WHERE tenant_id = $1 AND sent_at IS NOT NULL AND cancelled_at IS NULL
			AND submitted_at IS NULL ORDER BY supplier_id`, func(r *sql.Rows) error {
			var s string
			if err := r.Scan(&s); err != nil {
				return err
			}
			in.items[s] = append(in.items[s], Item{Kind: "campaign", Code: "evidence-request"})
			return nil
		}); err != nil {
			return err
		}
		if err := q(`SELECT supplier_id::text, endpoint, protocol FROM pqr.challenge WHERE tenant_id = $1 AND used_at IS NULL AND expires_at > now()
			ORDER BY supplier_id, endpoint, protocol`, func(r *sql.Rows) error {
			var s, ep, proto string
			if err := r.Scan(&s, &ep, &proto); err != nil {
				return err
			}
			in.items[s] = append(in.items[s], Item{Kind: "challenge", Code: proto, Ref: ep + "/" + proto})
			return nil
		}); err != nil {
			return err
		}
		rs, err := tx.QueryContext(ctx, `SELECT vendor_id, name, website, state, coalesce(supplier_id::text, ''), matched_by, error, applied_seq, action_keys
			FROM pqr.connector_vendor WHERE connector_id = $1`, connector)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			v := &vendorRow{}
			if err := rs.Scan(&v.ID, &v.Name, &v.Website, &v.State, &v.Supplier, &v.MatchedBy, &v.Error, &v.Applied, (*pq.StringArray)(&v.Keys)); err != nil {
				return err
			}
			in.vendors[v.ID] = v
		}
		return rs.Err()
	})
	if err != nil || !found {
		return nil, err
	}
	return in, nil
}

// pass talks to the instance; it changes only in.vendors.
func (j *Jobs) pass(ctx context.Context, connector, tenant string, in *input) Result {
	var res Result
	if err := in.mapping.Validate(); err != nil {
		res.Err = err
		return res
	}
	if err := ValidBase(in.base); err != nil {
		res.Err = err
		return res
	}
	secret, err := Open(j.Key, tenant, connector, in.sealed)
	if err != nil {
		res.Err = err
		return res
	}
	path := j.TokenPath
	if path == "" {
		path = "/oauth_token.do"
	}
	hc := j.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	c := &Client{Base: in.base, HTTP: hc, Map: in.mapping, Source: in.source, PageSize: 100, MaxTries: 5, Sleep: j.Sleep, Now: j.Now,
		Auth: &ClientCredentials{TokenURL: in.base + path, ClientID: in.clientID, ClientSecret: secret, HTTP: hc, Now: j.Now}}
	vendors, err := c.Vendors(ctx)
	if err != nil {
		res.Err = err
		return res
	}
	res.Read, res.Total = len(vendors), c.Total
	auto, _ := Match(vendors, in.domains)
	type todo struct {
		v      *vendorRow
		rating Rating
		open   []string
	}
	var work []todo
	for _, vd := range vendors {
		v := in.vendors[vd.ID]
		if v == nil {
			v = &vendorRow{ID: vd.ID}
			in.vendors[vd.ID] = v
		}
		v.Name, v.Website, v.changed = vd.Name, vd.Website, true
		prevSupplier := v.Supplier
		switch {
		case v.State == "ignored", v.State == "parked":
			// a person's decision, or a person's to clear
		case v.MatchedBy == "person" && len(in.domains[v.Supplier]) > 0:
			v.State = "matched"
		case auto[vd.ID] != "":
			v.State, v.Supplier, v.MatchedBy = "matched", auto[vd.ID], "domain"
		default:
			v.State, v.Supplier, v.MatchedBy = "review", "", ""
		}
		if v.Supplier != prevSupplier {
			v.Applied = 0 // a different supplier: its rating is new to this vendor
		}
		switch v.State {
		case "matched":
			res.Matched++
		case "review":
			res.Review++
			continue
		case "parked":
			res.Parked++
			continue
		default:
			continue
		}
		r, ok := in.ratings[v.Supplier]
		if !ok {
			continue // not rated yet: nothing to write
		}
		actions, open := Actions(v.Supplier, in.items[v.Supplier], v.Keys)
		if r.Seq <= v.Applied && SameKeys(open, sortedCopy(v.Keys)) {
			continue
		}
		r.Actions = actions
		work = append(work, todo{v, r, open})
	}
	sort.Slice(work, func(a, b int) bool { return work[a].v.ID < work[b].v.ID })
	for _, w := range work {
		err := c.Apply(ctx, w.v.ID, w.rating)
		switch {
		case err == nil:
			w.v.Applied, w.v.Keys, w.v.Error = w.rating.Seq, w.open, ""
			res.Written++
		case errors.Is(err, ErrPermanent):
			w.v.State, w.v.Error = "parked", trim(err.Error(), 1000)
			res.Matched--
			res.Parked++
			j.log().Warn("connector: vendor parked", "connector", connector, "vendor", w.v.ID, "err", err)
		default:
			// Out of retries, or the credentials: stop; the next pass
			// resumes where this one stopped (a write is an upsert).
			res.Err = err
			return res
		}
	}
	return res
}

func sortedCopy(s []string) []string {
	c := append([]string(nil), s...)
	sort.Strings(c)
	return c
}

// save records the vendors and the pass, as the tenant.
func (j *Jobs) save(ctx context.Context, connector, tenant string, in *input, res Result) error {
	now := j.now()
	return tenancy.Tx(ctx, j.DB, tenancy.ForTenant(tenant), func(tx *sql.Tx) error {
		ids := make([]string, 0, len(in.vendors))
		for id, v := range in.vendors {
			if v.changed {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		for _, id := range ids {
			v := in.vendors[id]
			var sup any
			if v.Supplier != "" {
				sup = v.Supplier
			}
			keys := v.Keys
			if keys == nil {
				keys = []string{}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.connector_vendor (connector_id, tenant_id, vendor_id, name, website, state, supplier_id,
					matched_by, applied_seq, action_keys, error, seen_at, updated_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)
				ON CONFLICT (connector_id, vendor_id) DO UPDATE SET name = EXCLUDED.name, website = EXCLUDED.website, state = EXCLUDED.state,
					supplier_id = EXCLUDED.supplier_id, matched_by = EXCLUDED.matched_by, applied_seq = EXCLUDED.applied_seq,
					action_keys = EXCLUDED.action_keys, error = EXCLUDED.error, seen_at = EXCLUDED.seen_at, updated_at = EXCLUDED.updated_at`,
				connector, tenant, v.ID, v.Name, v.Website, v.State, sup, v.MatchedBy, v.Applied, pq.StringArray(keys), v.Error, now); err != nil {
				return fmt.Errorf("connector: vendor %s: %w", v.ID, err)
			}
		}
		msg := ""
		if res.Err != nil {
			msg = trim(strings.ToValidUTF8(res.Err.Error(), ""), 1000)
		}
		_, err := tx.ExecContext(ctx, `UPDATE pqr.connector SET last_run_at = $2, last_ok_at = CASE WHEN $3 = '' THEN $2 ELSE last_ok_at END,
				last_error = $3, vendors_read = $4, vendors_total = $5, matched = $6, review = $7, parked = $8, written = $9
			WHERE id = $1`, connector, now, msg, res.Read, res.Total, res.Matched, res.Review, res.Parked, res.Written)
		return err
	})
}
