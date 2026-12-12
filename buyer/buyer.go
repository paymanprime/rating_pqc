// Package buyer holds what a buyer does to its own data, as one set of
// functions the signed-in application and the API both call (Stage 4 plan,
// "API, keys and webhooks": the API is the same code the portal uses, so
// they cannot disagree about a supplier). Each function runs in the
// caller's transaction, which acts as the buyer's principal; isolation is
// the database's.
package buyer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/discovery/normalise"
	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/export"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// UserError carries a message the caller may show as it is.
type UserError struct{ Msg string }

func (e *UserError) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &UserError{fmt.Sprintf(f, a...)} }

// ErrNotFound is a row the principal cannot see.
var ErrNotFound = errors.New("not found")

// ImportResult is what an import did.
type ImportResult struct {
	Rows     []evidence.Row     `json:"rows"`
	Problems []evidence.Problem `json:"problems"`
	New      int                `json:"new"`
}

// ImportSuppliers adds or updates the suppliers in a CSV file (the import
// template's columns) on the buyer's list, declares their endpoints, and
// queues discovery for each.
func ImportSuppliers(ctx context.Context, tx *sql.Tx, p tenancy.Principal, data []byte, now time.Time) (*ImportResult, error) {
	rows, problems, err := evidence.ParseImport(data, normalise.PSL)
	if err != nil {
		return nil, bad("%s", err.Error())
	}
	res := &ImportResult{Rows: rows, Problems: problems}
	for _, r := range rows {
		var sid string
		if err := tx.QueryRowContext(ctx, `SELECT pqr.supplier_ensure($1, $2)::text`, r.Domain, r.Name).Scan(&sid); err != nil {
			return nil, err
		}
		var inserted bool
		if err := tx.QueryRowContext(ctx, `INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier, label, service_kind) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, supplier_id) DO UPDATE SET tier = EXCLUDED.tier, label = EXCLUDED.label, service_kind = EXCLUDED.service_kind
			RETURNING xmax = 0`, p.Tenant, sid, r.Tier, r.Name, r.Kind).Scan(&inserted); err != nil {
			return nil, err
		}
		if inserted {
			res.New++
		}
		for _, d := range r.Declared {
			if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.endpoint (supplier_id, tenant_id, host, port, protocol, role, source, attribution)
				VALUES ($1, $2, $3, $4, $5, $6, 'buyer', 'declared') ON CONFLICT DO NOTHING`,
				sid, p.Tenant, d.Host, d.Port, d.Protocol, d.Role); err != nil {
				return nil, err
			}
		}
		if _, err := jobq.Insert(ctx, tx, evidence.KindDiscoverSupplier, p.Tenant+":"+sid+":"+now.UTC().Format("2006-01-02"),
			evidence.DiscoverArgs{Tenant: p.Tenant, Supplier: sid}, time.Time{}); err != nil {
			return nil, err
		}
	}
	err = tenancy.Audit(ctx, tx, p, "suppliers.import", fmt.Sprintf("%d suppliers", len(rows)),
		fmt.Sprintf("%d new, %d refused lines", res.New, len(problems)))
	return res, err
}

// DeclareEndpoints declares data-flow endpoints on a supplier the buyer has
// on its list: each spec is host, host:port or host:port/protocol.
func DeclareEndpoints(ctx context.Context, tx *sql.Tx, p tenancy.Principal, supplier string, specs []string) ([]evidence.Declared, error) {
	if len(specs) == 0 || len(specs) > 50 {
		return nil, bad("Give one to 50 endpoints.")
	}
	for _, s := range specs {
		if strings.ContainsAny(s, ",;\r\n\" ") {
			return nil, bad("Give each endpoint as host, host:port or host:port/protocol.")
		}
	}
	rows, problems, err := evidence.ParseImport([]byte("domain,tier,endpoints\nplaceholder.com,4,"+strings.Join(specs, " ")+"\n"), normalise.PSL)
	if err != nil || len(problems) > 0 || len(rows) != 1 || len(rows[0].Declared) == 0 {
		why := "Give the endpoint as host, host:port or host:port/protocol."
		if len(problems) > 0 {
			why = problems[0].Reason
		}
		return nil, bad("%s", why)
	}
	for _, d := range rows[0].Declared {
		if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.endpoint (supplier_id, tenant_id, host, port, protocol, role, source, attribution)
			VALUES ($1, $2, $3, $4, $5, $6, 'buyer', 'declared') ON CONFLICT DO NOTHING`, supplier, p.Tenant, d.Host, d.Port, d.Protocol, d.Role); err != nil {
			var pe *pq.Error
			if errors.As(err, &pe) && (pe.Code == "42501" || pe.Code == "23503" || pe.Code == "22P02") {
				return nil, ErrNotFound
			}
			return nil, err
		}
		if err := tenancy.Audit(ctx, tx, p, "endpoint.declare", "supplier:"+supplier, fmt.Sprintf("%s:%d/%s", d.Host, d.Port, d.Protocol)); err != nil {
			return nil, err
		}
	}
	return rows[0].Declared, nil
}

// TimeZones offered for a recipient; any IANA name is accepted.
var TimeZones = []string{"America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "Europe/London",
	"Europe/Berlin", "Europe/Paris", "Asia/Kolkata", "Asia/Singapore", "Asia/Tokyo", "Australia/Sydney", "UTC"}

// SendTime is 09:00 on day in the recipient's time zone (Stage 3 plan,
// "January's dates").
func SendTime(day, zone string) (time.Time, error) {
	loc, err := time.LoadLocation(zone)
	if err != nil || zone == "" || zone == "Local" {
		return time.Time{}, fmt.Errorf("unknown time zone %q", zone)
	}
	d, err := time.ParseInLocation("2006-01-02", day, loc)
	if err != nil {
		return time.Time{}, errors.New("the date should look like 2027-01-19")
	}
	// 09:00 on the wall clock, also on a day the clocks change.
	return time.Date(d.Year(), d.Month(), d.Day(), 9, 0, 0, 0, loc), nil
}

// Campaign is a request for evidence.
type Campaign struct {
	Supplier string // on the buyer's list
	Email    string // the supplier contact
	Zone     string // the contact's IANA time zone
	Day      string // YYYY-MM-DD; it goes at 09:00 there
}

// CreateCampaign schedules a request for evidence; the tier sets the
// questions asked.
func CreateCampaign(ctx context.Context, tx *sql.Tx, p tenancy.Principal, bank *evidence.Bank, in Campaign, now time.Time) (string, time.Time, error) {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if len(email) > 254 || !strings.Contains(email, "@") || strings.ContainsAny(email, " \r\n<>,;") {
		return "", time.Time{}, bad("Give the supplier contact's email address.")
	}
	sendAt, err := SendTime(in.Day, in.Zone)
	if err != nil {
		return "", time.Time{}, bad("%s", err.Error())
	}
	if sendAt.Before(now.Add(-time.Minute)) {
		return "", time.Time{}, bad("09:00 on that day has passed in the recipient's time zone. Choose a later day.")
	}
	var tier int
	var kind, from string
	err = tx.QueryRowContext(ctx, `SELECT ts.tier, ts.service_kind, coalesce(NULLIF(t.campaign_from, ''), t.name) FROM pqr.tenant_supplier ts
		JOIN pqr.tenant t ON t.id = ts.tenant_id WHERE ts.tenant_id = $1 AND ts.supplier_id::text = $2`, p.Tenant, in.Supplier).Scan(&tier, &kind, &from)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, ErrNotFound
	}
	if err != nil {
		return "", time.Time{}, err
	}
	var contact, id string
	if err := tx.QueryRowContext(ctx, `SELECT pqr.supplier_contact_ensure($1, $2)::text`, in.Supplier, email).Scan(&contact); err != nil {
		return "", time.Time{}, err
	}
	if err := tx.QueryRowContext(ctx, `INSERT INTO pqr.campaign (tenant_id, supplier_id, tier, from_name, contact_email, contact_user, time_zone, send_at, due_at, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id::text`,
		p.Tenant, in.Supplier, tier, from, email, contact, in.Zone, sendAt, sendAt.Add(30*24*time.Hour), p.User).Scan(&id); err != nil {
		return "", time.Time{}, err
	}
	for _, q := range bank.Asked(tier, kind) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.campaign_item VALUES ($1, $2, $3, $4)`, id, p.Tenant, in.Supplier, q.ID); err != nil {
			return "", time.Time{}, err
		}
	}
	err = tenancy.Audit(ctx, tx, p, "campaign.create", "campaign:"+id, fmt.Sprintf("to %s, tier %d, sends %s", email, tier, sendAt.UTC().Format(time.RFC3339)))
	return id, sendAt, err
}

// Limits on asking for packs: a pack takes minutes of rendering.
const (
	MaxQueuedExports = 2
	MaxExportsPerDay = 20
)

// RequestExport asks for a regulator pack as of a date.
func RequestExport(ctx context.Context, tx *sql.Tx, p tenancy.Principal, asOf, now time.Time) (string, error) {
	today := now.UTC().Truncate(24 * time.Hour)
	if asOf.After(today) || asOf.Before(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		return "", bad("Choose a date from 1 January 2026 to today.")
	}
	var queued, day int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE state = 'queued'), count(*) FILTER (WHERE requested_at > now() - interval '1 day')
		FROM pqr.export WHERE tenant_id = $1`, p.Tenant).Scan(&queued, &day); err != nil {
		return "", err
	}
	if queued >= MaxQueuedExports {
		return "", bad("%d packs are already being built. Wait for one to finish.", queued)
	}
	if day >= MaxExportsPerDay {
		return "", bad("Your organisation has asked for %d packs in the last day, the most we build. Try again tomorrow.", day)
	}
	var id string
	if err := tx.QueryRowContext(ctx, `INSERT INTO pqr.export (tenant_id, as_of, requested_by) VALUES ($1, $2, $3) RETURNING id::text`,
		p.Tenant, asOf, p.User).Scan(&id); err != nil {
		return "", err
	}
	if err := export.Enqueue(ctx, tx, p.Tenant, id); err != nil {
		return "", err
	}
	return id, tenancy.Audit(ctx, tx, p, "export.create", "export:"+id, "as of "+asOf.Format("2006-01-02"))
}

// Rating is a supplier's current rating as the API gives it.
type Rating struct {
	Supplier     string          `json:"supplier"`
	Name         string          `json:"name"`
	Domain       string          `json:"domain"`
	Tier         int             `json:"tier"`
	Rated        bool            `json:"rated"`
	Band         string          `json:"band,omitempty"`
	Score        float64         `json:"score"`
	Lo           float64         `json:"lo"`
	Hi           float64         `json:"hi"`
	Coverage     float64         `json:"coverage"`
	Observed     *float64        `json:"observed_part,omitempty"`
	Attested     *float64        `json:"attested_part,omitempty"`
	TriageClass  string          `json:"triage_class,omitempty"`
	TriageReason string          `json:"triage_reason,omitempty"`
	Method       string          `json:"method,omitempty"`
	Profile      string          `json:"profile,omitempty"`
	ProfileHash  string          `json:"profile_hash,omitempty"`
	Snapshot     string          `json:"snapshot,omitempty"`
	AsOf         *time.Time      `json:"as_of,omitempty"`
	Computed     *time.Time      `json:"computed_at,omitempty"`
	Findings     json.RawMessage `json:"findings,omitempty"`
}

// Ratings returns the latest rating of each supplier on the buyer's list,
// or of one supplier when supplier is not empty.
func Ratings(ctx context.Context, tx *sql.Tx, tenant, supplier string) ([]Rating, error) {
	rs, err := tx.QueryContext(ctx, `SELECT s.id::text, coalesce(NULLIF(ts.label, ''), s.name), s.domain, ts.tier, r.band, r.score::float8, r.lo::float8,
		r.hi::float8, r.coverage::float8, r.observed_part, r.attested_part, r.triage_class, r.triage_reason, r.method, r.profile, r.profile_hash,
		r.snapshot, r.as_of, r.computed_at, r.findings
		FROM pqr.tenant_supplier ts JOIN pqr.supplier s ON s.id = ts.supplier_id
		LEFT JOIN LATERAL (SELECT * FROM pqr.rating x WHERE x.tenant_id = ts.tenant_id AND x.supplier_id = ts.supplier_id
		  ORDER BY x.computed_at DESC, x.id DESC LIMIT 1) r ON true
		WHERE ts.tenant_id = $1 AND ($2 = '' OR s.id::text = $2) ORDER BY s.name, s.id LIMIT 10000`, tenant, supplier)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []Rating
	for rs.Next() {
		var r Rating
		var band, class, reason, method, profile, hash, snap sql.NullString
		var score, lo, hi, cov, obs, att sql.NullFloat64
		var asOf, computed sql.NullTime
		var findings []byte
		if err := rs.Scan(&r.Supplier, &r.Name, &r.Domain, &r.Tier, &band, &score, &lo, &hi, &cov, &obs, &att, &class, &reason, &method,
			&profile, &hash, &snap, &asOf, &computed, &findings); err != nil {
			return nil, err
		}
		if band.Valid {
			r.Rated, r.Band, r.Score, r.Lo, r.Hi, r.Coverage = true, band.String, score.Float64, lo.Float64, hi.Float64, cov.Float64
			r.TriageClass, r.TriageReason, r.Method, r.Profile, r.ProfileHash, r.Snapshot = class.String, reason.String, method.String,
				profile.String, hash.String, snap.String
			a, c := asOf.Time.UTC(), computed.Time.UTC()
			r.AsOf, r.Computed, r.Findings = &a, &c, findings
			if obs.Valid {
				r.Observed = &obs.Float64
			}
			if att.Valid {
				r.Attested = &att.Float64
			}
		}
		out = append(out, r)
	}
	return out, rs.Err()
}
