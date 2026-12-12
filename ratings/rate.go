package ratings

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/profileadmin"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/webhook"
)

// Result is one stored rating.
type Result struct {
	ID        string
	Rating    score.Rating
	Placement score.Placement
	Previous  string // the previous triage class, or ""
}

// Bits is the rating's score, lower and upper bound as IEEE 754 bits: what
// recomputation must reproduce exactly (F-5, U-13).
func Bits(r score.Rating) string {
	return fmt.Sprintf("%016x %016x %016x", math.Float64bits(r.Score), math.Float64bits(r.Lo), math.Float64bits(r.Hi))
}

// Rate builds, scores, triages and stores one supplier's rating for the
// tenant tx acts for. A changed triage class queues the buyer's email in the
// same transaction.
func Rate(ctx context.Context, tx *sql.Tx, d *Deps, tenant, supplier string, asOf time.Time) (*Result, error) {
	in, err := Build(ctx, tx, d.bank(), tenant, supplier, asOf)
	if err != nil {
		return nil, err
	}
	m, pv, err := d.methodFor(ctx, tx, tenant, asOf)
	if err != nil {
		return nil, err
	}
	r, err := score.Score(in.Snapshot, in.Profile, m)
	if err != nil {
		return nil, err
	}
	pl, err := score.Triage(in.Service, in.Snapshot, r, in.Profile, in.Buyer)
	if err != nil {
		return nil, err
	}
	res := &Result{Rating: r, Placement: pl}
	var prev, prevBand sql.NullString
	var prevScore sql.NullFloat64
	err = tx.QueryRowContext(ctx, `SELECT triage_class, band, score::float8 FROM pqr.rating WHERE tenant_id = $1 AND supplier_id = $2
		ORDER BY computed_at DESC, id DESC LIMIT 1`, tenant, supplier).Scan(&prev, &prevBand, &prevScore)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	res.Previous = prev.String

	body, err := json.Marshal(in.Snapshot)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.rating_snapshot (id, tenant_id, supplier_id, body, sha256) VALUES ($1, $2, $3, $4, $5)`,
		in.Snapshot.ID, tenant, supplier, body, hex.EncodeToString(sum[:])); err != nil {
		return nil, err
	}
	s, _ := json.Marshal(r.S)
	findings, _ := json.Marshal(r.Findings)
	if findings == nil || string(findings) == "null" {
		findings = []byte("[]")
	}
	var observed any
	for _, e := range in.Snapshot.Endpoints {
		if t, ok := observed.(time.Time); e.KEX != nil && (!ok || e.ObservedAt.After(t)) {
			observed = e.ObservedAt
		}
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO pqr.rating (tenant_id, supplier_id, score, lo, hi, band, coverage, covered, applicable, s, neff,
		findings, bits, method, profile, profile_hash, snapshot, triage_class, triage_reason, priority, as_of, observed_at, observed_part, attested_part)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24) RETURNING id::text`,
		tenant, supplier, r.Score, r.Lo, r.Hi, r.Band, r.Coverage, r.Covered, r.Applicable, s, r.Neff, findings, Bits(r),
		r.Method, r.Profile, r.ProfileHash, r.Snapshot, pl.Class, pl.Reason, pl.Priority, in.Snapshot.AsOf, observed, r.Observed, r.Attested).Scan(&res.ID)
	if err != nil {
		return nil, err
	}
	if pv != nil {
		if err := storePreview(ctx, tx, tenant, supplier, in, pv); err != nil {
			return nil, err
		}
	}
	if prev.Valid && prev.String != pl.Class {
		if _, err := jobq.Insert(ctx, tx, KindNotify, res.ID, notifyArgs{Tenant: tenant, Supplier: supplier, Rating: res.ID,
			Name: in.Name, From: prev.String, To: pl.Class, Reason: pl.Reason, Band: r.Band, Score: r.Score}, time.Time{}); err != nil {
			return nil, err
		}
	}
	// Webhooks: a new band or a score that moved by a tenth or more; a new
	// triage class. The first rating is a change from nothing.
	now := time.Now()
	if !prevBand.Valid || prevBand.String != r.Band || math.Abs(prevScore.Float64-r.Score) >= 0.1 {
		ev := RatingEvent{Supplier: supplier, Rating: res.ID, Band: r.Band, Score: round1(r.Score), Lo: round1(r.Lo), Hi: round1(r.Hi),
			Coverage: math.Round(r.Coverage*1000) / 1000, Method: r.Method, Profile: r.Profile, AsOf: in.Snapshot.AsOf}
		if prevBand.Valid {
			ev.PreviousBand, ev.PreviousScore = prevBand.String, ptr(round1(prevScore.Float64))
		}
		if err := webhook.Publish(ctx, tx, tenant, webhook.RatingChanged, ev, now); err != nil {
			return nil, err
		}
	}
	if !prev.Valid || prev.String != pl.Class {
		ev := TriageEvent{Supplier: supplier, Rating: res.ID, Class: pl.Class, Previous: prev.String, Reason: pl.Reason, Priority: pl.Priority}
		if err := webhook.Publish(ctx, tx, tenant, webhook.TriageChanged, ev, now); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// storePreview scores the stored snapshot again under the coming method and
// keeps the result beside the rating, labelled with the date it comes into
// force (Stage 5 plan: "1 to 30 June. Ratings are shown under both 1.0 and
// 1.1, labelled.").
func storePreview(ctx context.Context, tx *sql.Tx, tenant, supplier string, in *Input, pv *Preview) error {
	r, err := score.Score(in.Snapshot, in.Profile, pv.Method)
	if err != nil {
		return err
	}
	findings, _ := json.Marshal(r.Findings)
	if findings == nil || string(findings) == "null" {
		findings = []byte("[]")
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO pqr.rating_preview (tenant_id, supplier_id, method, score, lo, hi, band, observed_part, attested_part,
		findings, bits, profile, profile_hash, snapshot, in_force_from, computed_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, now())
		ON CONFLICT (tenant_id, supplier_id, method) DO UPDATE SET score = EXCLUDED.score, lo = EXCLUDED.lo, hi = EXCLUDED.hi,
		  band = EXCLUDED.band, observed_part = EXCLUDED.observed_part, attested_part = EXCLUDED.attested_part, findings = EXCLUDED.findings,
		  bits = EXCLUDED.bits, profile = EXCLUDED.profile, profile_hash = EXCLUDED.profile_hash, snapshot = EXCLUDED.snapshot,
		  in_force_from = EXCLUDED.in_force_from, computed_at = now()`,
		tenant, supplier, r.Method, r.Score, r.Lo, r.Hi, r.Band, r.Observed, r.Attested, findings, Bits(r), r.Profile, r.ProfileHash, r.Snapshot, pv.From)
	return err
}

// RatingEvent is rating.changed's data.
type RatingEvent struct {
	Supplier      string    `json:"supplier"`
	Rating        string    `json:"rating"`
	Band          string    `json:"band"`
	Score         float64   `json:"score"`
	Lo            float64   `json:"lo"`
	Hi            float64   `json:"hi"`
	Coverage      float64   `json:"coverage"`
	Method        string    `json:"method"`
	Profile       string    `json:"profile"`
	AsOf          time.Time `json:"as_of"`
	PreviousBand  string    `json:"previous_band,omitempty"`
	PreviousScore *float64  `json:"previous_score,omitempty"`
}

// TriageEvent is triage.changed's data.
type TriageEvent struct {
	Supplier string  `json:"supplier"`
	Rating   string  `json:"rating"`
	Class    string  `json:"class"`
	Previous string  `json:"previous,omitempty"`
	Reason   string  `json:"reason"`
	Priority float64 `json:"priority"`
}

func round1(x float64) float64 { return math.Round(x*10) / 10 }

func ptr[T any](v T) *T { return &v }

// Recompute scores a stored rating's snapshot again under the profile and
// method it names, and reports whether the bits match (U-13 in production).
func Recompute(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, ratingID string) (stored, again string, err error) {
	var body []byte
	var profile, hash, method string
	err = q.QueryRowContext(ctx, `SELECT r.bits, s.body, r.profile, r.profile_hash, r.method FROM pqr.rating r
		JOIN pqr.rating_snapshot s ON s.id = r.snapshot WHERE r.id = $1`, ratingID).Scan(&stored, &body, &profile, &hash, &method)
	if err != nil {
		return "", "", err
	}
	var snap score.Snapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return stored, "", err
	}
	p, err := profileadmin.LoadRated(ctx, q, profile, hash)
	if err != nil {
		return stored, "", err
	}
	if p.Hash() != hash {
		return stored, "", fmt.Errorf("profile %s has changed since the rating (hash %s, now %s)", profile, hash, p.Hash())
	}
	m, err := score.LookupMethod(method)
	if err != nil {
		return stored, "", err
	}
	r, err := score.Score(snap, p, m)
	if err != nil {
		return stored, "", err
	}
	return stored, Bits(r), nil
}
