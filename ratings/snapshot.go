// Package ratings builds a supplier's snapshot for one buyer, scores it with
// method 0.9 under the buyer's profile, applies triage, stores the snapshot
// and the rating together (so any rating can be recomputed to the bit), and
// tells the buyer when a supplier's triage class changes.
//
// Every read runs as the worker acting for that one buyer (tenancy's system
// role), so the database's row security decides what a rating may use: the
// buyer's own endpoints and exclusions, discovered endpoints of suppliers on
// its list, and only answers the supplier released to it.
package ratings

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/profileadmin"
	"github.com/paymanprime/rating_pqc/score"
)

// Input is everything one rating is computed from.
type Input struct {
	Tenant, Supplier string
	Name             string // the buyer's label for the supplier, else its name
	Snapshot         score.Snapshot
	Service          score.Service
	Buyer            score.Buyer
	Profile          *score.Profile
	// For the grading queue's impact check: which item an answer feeds.
	ItemByAnswer map[string]string
}

// SnapshotID names a snapshot by buyer, supplier and time, so a rating can be
// found and recomputed from it.
func SnapshotID(tenant, supplier string, asOf time.Time) string {
	return tenant + "/" + supplier + "/" + asOf.UTC().Format(time.RFC3339Nano)
}

// Build reads one supplier's snapshot for the tenant the transaction acts for.
func Build(ctx context.Context, tx *sql.Tx, bank *evidence.Bank, tenant, supplier string, asOf time.Time) (*Input, error) {
	in := &Input{Tenant: tenant, Supplier: supplier, ItemByAnswer: map[string]string{}}
	in.Snapshot = score.Snapshot{ID: SnapshotID(tenant, supplier, asOf), AsOf: asOf.UTC()}

	var profile, kind string
	var z float64
	var tier int
	var req, tenantReq sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT t.profile, t.horizon_z::float8, t.required_by, ts.tier, ts.service_kind, ts.required_by,
		coalesce(NULLIF(ts.label, ''), s.name)
		FROM pqr.tenant_supplier ts JOIN pqr.tenant t ON t.id = ts.tenant_id JOIN pqr.supplier s ON s.id = ts.supplier_id
		WHERE ts.tenant_id = $1 AND ts.supplier_id = $2`, tenant, supplier).
		Scan(&profile, &z, &tenantReq, &tier, &kind, &req, &in.Name)
	if err != nil {
		return nil, fmt.Errorf("ratings: %s is not on the list: %w", supplier, err)
	}
	// A published profile, or the tenant's own custom profile in its active
	// version (Stage 6).
	if in.Profile, err = profileadmin.Load(ctx, tx, tenant, profile); err != nil {
		return nil, err
	}
	in.Buyer = score.Buyer{Z: z}
	in.Service = score.Service{Supplier: supplier, Tier: tier}
	if req.Valid {
		in.Service.RequiredBy = &req.Time
	} else if tenantReq.Valid {
		in.Service.RequiredBy = &tenantReq.Time
	}

	if err := buildEndpoints(ctx, tx, in, tenant, supplier); err != nil {
		return nil, err
	}
	if err := buildAssets(ctx, tx, in, tenant, supplier); err != nil {
		return nil, err
	}
	if err := buildItems(ctx, tx, bank, in, supplier, tier, kind); err != nil {
		return nil, err
	}
	if err := buildEvents(ctx, tx, in); err != nil {
		return nil, err
	}
	return in, nil
}

// EndpointID names an endpoint in a snapshot: host, port and protocol, which
// a buyer recognises in a finding.
func EndpointID(host string, port int, protocol string) string {
	return fmt.Sprintf("%s:%d/%s", host, port, protocol)
}

func buildEndpoints(ctx context.Context, tx *sql.Tx, in *Input, tenant, supplier string) error {
	// Signed-handshake evidence (Stage 4, E4) stands in for an endpoint our
	// probes cannot reach: passing, not contradicted by outside probes, and
	// fresher than e4.Fresh at the snapshot's date. A supplier's own run of
	// the on-premises bundle (Stage 6, E3) is shown, not counted.
	rs, err := tx.QueryContext(ctx, `SELECT e.host, e.port, e.protocol, coalesce(er.role, e.role), e.attribution, e.tenant_id IS NOT NULL, e.edge, e.browser_facing,
		e.origin_leg, os.majority, os.observed_at, df.x_years::float8, ev.observation, ev.checked_at, er.role IS NOT NULL, mtc.detail
		FROM pqr.endpoint e
		LEFT JOIN pqr.endpoint_role er ON er.endpoint_id = e.id AND er.tenant_id = $1
		LEFT JOIN pqr.target t ON t.host = e.host AND t.port = e.port AND t.protocol = e.protocol
		LEFT JOIN pqr.observation_state os ON os.target_id = t.id
		LEFT JOIN pqr.data_flow df ON df.endpoint_id = e.id AND df.tenant_id = $1
		LEFT JOIN LATERAL (SELECT he.observation, he.checked_at FROM pqr.handshake_evidence he
		  WHERE he.supplier_id = e.supplier_id AND he.host = e.host AND he.port = e.port AND he.protocol = e.protocol
		    AND he.passed AND he.agrees IS NOT FALSE AND he.grade = 4 AND he.checked_at <= $3 AND he.checked_at > $3 - interval '45 days'
		  ORDER BY he.checked_at DESC LIMIT 1) ev ON true
		LEFT JOIN LATERAL (SELECT o.detail FROM pqr.observation o WHERE o.target_id = t.id AND o.probe = 'MTC' AND o.outcome = 'ok'
		    AND o.at <= $3 AND o.at > $3 - interval '14 days' ORDER BY o.at DESC LIMIT 1) mtc ON true
		WHERE e.supplier_id = $2 AND e.removed_at IS NULL AND (e.tenant_id IS NULL OR e.tenant_id = $1)
		  AND NOT EXISTS (SELECT 1 FROM pqr.endpoint_exclusion x WHERE x.tenant_id = $1 AND x.endpoint_id = e.id)
		ORDER BY e.host, e.port, e.protocol, e.tenant_id NULLS FIRST`, tenant, supplier, in.Snapshot.AsOf)
	if err != nil {
		return err
	}
	defer rs.Close()
	byID := map[string]int{}
	for rs.Next() {
		var host, proto, role, attr string
		var port, originLeg int
		var declared, edge, browser, confirmed bool
		var majority, signed, mtcObs []byte
		var observed, signedAt sql.NullTime
		var flow sql.NullFloat64
		if err := rs.Scan(&host, &port, &proto, &role, &attr, &declared, &edge, &browser, &originLeg, &majority, &observed, &flow,
			&signed, &signedAt, &confirmed, &mtcObs); err != nil {
			return err
		}
		e := score.Endpoint{ID: EndpointID(host, port, proto), Omega: evidence.Omega(role), Attribution: evidence.Attribution(attr),
			Declared: declared, Confirmed: confirmed, Edge: edge, OriginLeg: score.Grade(originLeg), BrowserFacing: browser && proto == "tls"}
		if len(majority) > 0 && observed.Valid {
			var o monitor.Obs
			if err := json.Unmarshal(majority, &o); err != nil {
				return err
			}
			if !monitor.Failed(o.Class) && o.KEX != nil {
				e.KEX, e.Chain, e.ObservedAt = o.KEX, o.Chain, observed.Time
			}
		}
		if len(mtcObs) > 0 && e.BrowserFacing {
			if m, err := mtcFound(mtcObs); err != nil {
				return err
			} else if m != nil {
				e.MTC = m
			}
		}
		if e.KEX == nil && len(signed) > 0 && signedAt.Valid {
			var o monitor.Obs
			if err := json.Unmarshal(signed, &o); err != nil {
				return err
			}
			if o.KEX != nil {
				e.KEX, e.Chain, e.ObservedAt = o.KEX, o.Chain, signedAt.Time
			}
		}
		// The same host found by discovery and declared by the buyer is one
		// endpoint: the buyer's declaration wins (attribution 1).
		if i, ok := byID[e.ID]; ok {
			if declared {
				prev := in.Snapshot.Endpoints[i]
				e.KEX, e.Chain, e.ObservedAt, e.MTC = prev.KEX, prev.Chain, prev.ObservedAt, prev.MTC
				in.Snapshot.Endpoints[i] = e
			}
		} else {
			byID[e.ID] = len(in.Snapshot.Endpoints)
			in.Snapshot.Endpoints = append(in.Snapshot.Endpoints, e)
		}
		if flow.Valid {
			in.Service.Flows = append(in.Service.Flows, score.Flow{Endpoint: e.ID, X: flow.Float64})
		}
	}
	return rs.Err()
}

// buildItems: every question in the bank. One the buyer's tier does not ask,
// or that does not apply to the service kind, is not applicable; an answer
// counts once the supplier has released it to this buyer and the signer has
// graded it.
func buildItems(ctx context.Context, tx *sql.Tx, bank *evidence.Bank, in *Input, supplier string, tier int, kind string) error {
	type ans struct {
		id, body, naReason        string
		na, noAction              bool
		dated, planned, submitted sql.NullTime
		artefact                  sql.NullString
		rubric                    sql.NullFloat64
		grade                     sql.NullInt64
		contradicted              bool
		cmvpStatus                sql.NullString
	}
	answers := map[string]ans{}
	rs, err := tx.QueryContext(ctx, `SELECT a.id::text, a.question_id, a.body, a.not_applicable, a.na_reason, a.no_action, a.dated_at, a.planned_for,
		a.submitted_at, a.artefact_id::text, g.rubric::float8, g.grade,
		EXISTS (SELECT 1 FROM pqr.contradiction x WHERE x.answer_id = a.id
		        AND (x.resolved_at IS NULL OR lower(x.resolution) NOT LIKE 'claim upheld%')),
		c.status
		FROM pqr.answer a
		LEFT JOIN LATERAL (SELECT rubric, grade, verification_id FROM pqr.grade_queue q WHERE q.answer_id = a.id AND q.state = 'graded'
		                   ORDER BY graded_at DESC LIMIT 1) g ON true
		LEFT JOIN pqr.verification v ON v.id = g.verification_id AND v.kind = 'cmvp'
		LEFT JOIN pqr.cmvp_certificate c ON c.cert = v.cmvp_cert
		WHERE a.supplier_id = $1 AND a.status = 'submitted'`, supplier)
	if err != nil {
		return err
	}
	for rs.Next() {
		var a ans
		var qid string
		if err := rs.Scan(&a.id, &qid, &a.body, &a.na, &a.naReason, &a.noAction, &a.dated, &a.planned, &a.submitted, &a.artefact,
			&a.rubric, &a.grade, &a.contradicted, &a.cmvpStatus); err != nil {
			rs.Close()
			return err
		}
		answers[qid] = a
		in.ItemByAnswer[a.id] = qid
	}
	rs.Close()
	asked := map[string]bool{}
	for _, q := range bank.Asked(tier, kind) {
		asked[q.ID] = true
	}
	for _, q := range bank.Items {
		it := score.Item{ID: q.ID, Dim: q.Dim, V: q.Importance, Applies: true}
		if ok, why := q.Applies(kind); !ok {
			it.Applies, it.NAReason = false, why
		} else if !asked[q.ID] {
			it.Applies, it.NAReason = false, fmt.Sprintf("not asked at tier %d", tier)
		}
		if a, ok := answers[q.ID]; ok && it.Applies {
			if a.na {
				it.Applies, it.NAReason = false, "the supplier says: "+strings.TrimSpace(a.naReason)
			} else {
				it.Answered = true
				it.NoAction = a.noAction
				it.Contradicted = a.contradicted
				it.Artefact = a.artefact.String
				switch {
				case a.dated.Valid:
					it.DatedAt = a.dated.Time
				case a.submitted.Valid:
					it.DatedAt = a.submitted.Time
				}
				if a.grade.Valid {
					it.Grade = score.Grade(a.grade.Int64)
					it.Rubric = a.rubric.Float64
				}
				if a.cmvpStatus.Valid {
					// Validated-module evidence counts while NIST lists the
					// certificate as active, and not at all once it does not.
					it.Kind, it.Active = "module-cert", strings.EqualFold(a.cmvpStatus.String, "active")
				}
			}
			if q.Roadmap && a.planned.Valid && a.grade.Valid {
				d := a.planned.Time
				in.Service.RoadmapDate, in.Service.RoadmapGrade = &d, score.Grade(a.grade.Int64)
			}
		}
		in.Snapshot.Items = append(in.Snapshot.Items, it)
	}
	return nil
}

// buildEvents reads the watch feed and, for each event a profile rule
// enforces on browser-facing chains, the supplier's observed response: clean
// now, or when it became clean.
func buildEvents(ctx context.Context, tx *sql.Tx, in *Input) error {
	rs, err := tx.QueryContext(ctx, `SELECT id, announced, enforced, scope FROM pqr.event WHERE announced <= $1 ORDER BY id`, in.Snapshot.AsOf)
	if err != nil {
		return err
	}
	type ev struct {
		id                  string
		announced, enforced time.Time
		scope               []string
	}
	var evs []ev
	for rs.Next() {
		var e ev
		var enforced sql.NullTime
		var scope string
		if err := rs.Scan(&e.id, &e.announced, &enforced, &scope); err != nil {
			rs.Close()
			return err
		}
		e.enforced = enforced.Time
		e.scope = pgTextArray(scope)
		evs = append(evs, e)
		in.Snapshot.Events = append(in.Snapshot.Events, score.Event{ID: e.id, Date: e.announced, Scope: e.scope})
	}
	rs.Close()
	for _, e := range evs {
		var rule *score.DatedRule
		for i := range in.Profile.Dated {
			if in.Profile.Dated[i].ID == e.id {
				rule = &in.Profile.Dated[i]
			}
		}
		if rule == nil || e.enforced.IsZero() {
			continue
		}
		var relevant, violating int
		var cleanSince time.Time
		for _, ep := range in.Snapshot.Endpoints {
			if !ep.BrowserFacing || ep.KEX == nil {
				continue
			}
			relevant++
			bad := false
			for _, k := range ep.Chain {
				bad = bad || (k.CA && strings.EqualFold(k.Alg, rule.CAAlg) && k.Param == rule.CAParam)
			}
			if bad {
				violating++
			} else if ep.ObservedAt.After(cleanSince) {
				cleanSince = ep.ObservedAt
			}
		}
		if relevant == 0 {
			continue // nothing the rule applies to: no response to observe
		}
		r := score.Response{Event: e.id, Announced: e.announced, Enforced: e.enforced}
		if violating == 0 {
			// Clean now. We know it was clean by the latest confirmed
			// observation; an endpoint clean before the announcement counts
			// from the announcement.
			fc := cleanSince
			if fc.Before(e.announced) {
				fc = e.announced
			}
			r.FirstClean = &fc
		}
		in.Snapshot.Responses = append(in.Snapshot.Responses, r)
	}
	sort.Slice(in.Snapshot.Responses, func(i, j int) bool { return in.Snapshot.Responses[i].Event < in.Snapshot.Responses[j].Event })
	return nil
}

// pgTextArray reads PostgreSQL's text form of a one-dimensional text array
// of simple words, as event scopes are.
func pgTextArray(s string) []string {
	s = strings.TrimSuffix(strings.TrimPrefix(s, "{"), "}")
	if s == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		out = append(out, strings.Trim(p, `"`))
	}
	return out
}
