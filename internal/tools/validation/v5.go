package validation

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/stats"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// V5 (Stage 4 plan, "V5: sensitivity"): perturb the dimension weights and
// the profile's levels 1,000 times, each by a random factor between 0.8 and
// 1.2 (weights renormalised), re-score every supplier, and compare each
// ordering with the default by Kendall's tau-b. The median must be at least
// 0.85. The real run uses the monitored portfolio; if it has fewer than 100
// suppliers, the synthetic set is added, labelled as such.

// V5Target is the median tau the plan requires.
const V5Target = 0.85

// V5Report is a run's outcome.
type V5Report struct {
	Suppliers int       `json:"suppliers"`
	Synthetic int       `json:"synthetic"` // of which synthetic
	Runs      int       `json:"runs"`
	Seed      uint64    `json:"seed"`
	Method    string    `json:"method"`
	Profile   string    `json:"profile"`
	Median    float64   `json:"median_tau"`
	P5        float64   `json:"p5_tau"`
	Min       float64   `json:"min_tau"`
	Pass      bool      `json:"pass"`
	Taus      []float64 `json:"-"`
}

// Synthetic returns n synthetic suppliers, reproducible from the seed: 2 to
// 8 endpoints with random groups and chains, and 0% to 100% of 30
// questions answered (the Stage 3 pre-run's generator).
func Synthetic(n int, seed uint64, asOf time.Time) []score.Snapshot {
	rg := rand.New(rand.NewPCG(seed, 2027))
	groups := []string{"X25519", "X25519", "P-256", "P-384", "X25519MLKEM768", "X25519MLKEM768", "SecP384r1MLKEM1024"}
	keys := []score.Key{{Alg: "rsa", Bits: 2048}, {Alg: "rsa", Bits: 4096}, {Alg: "ecdsa", Param: "P-256"}, {Alg: "ecdsa", Param: "P-384"}}
	out := make([]score.Snapshot, 0, n)
	for i := 0; i < n; i++ {
		s := score.Snapshot{ID: fmt.Sprintf("v5-synthetic-%03d", i), AsOf: asOf}
		for j, k := 0, 2+rg.IntN(7); j < k; j++ {
			e := score.Endpoint{ID: fmt.Sprint("e", j), Omega: []float64{1, 0.6, 0.3, 0.1}[rg.IntN(4)], Attribution: 0.85 + 0.15*rg.Float64(),
				ObservedAt: asOf, Edge: rg.IntN(3) == 0, Declared: true,
				KEX: &score.KEX{Protocol: "tls", Group: groups[rg.IntN(len(groups))], PQSupported: rg.IntN(4) == 0}}
			e.Chain = []score.Key{keys[rg.IntN(len(keys))], keys[rg.IntN(len(keys))]}
			e.Chain[1].CA = true
			s.Endpoints = append(s.Endpoints, e)
		}
		answered := rg.Float64()
		// A fixed order of dimensions, so the draws reproduce.
		for _, dn := range [][2]int{{3, 5}, {4, 5}, {5, 15}, {6, 5}} {
			for j := 0; j < dn[1]; j++ {
				it := score.Item{ID: fmt.Sprintf("d%dq%02d", dn[0], j), Dim: dn[0], V: 1, Applies: true}
				if rg.Float64() < answered {
					it.Answered, it.Rubric, it.Grade, it.DatedAt = true, []float64{0, 0.5, 1}[rg.IntN(3)], score.Grade(1+rg.IntN(3)), asOf
				}
				s.Items = append(s.Items, it)
			}
		}
		out = append(out, s)
	}
	return out
}

// Portfolio reads the latest rating snapshot of every supplier of every
// tenant with ratings on, each as its tenant's system principal.
func Portfolio(ctx context.Context, db *sql.DB) ([]score.Snapshot, error) {
	var tenants []string
	err := tenancy.Tx(ctx, db, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT tenant_id::text FROM pqr.tenants_with('ratings')`)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var t string
			if err := rs.Scan(&t); err != nil {
				return err
			}
			tenants = append(tenants, t)
		}
		return rs.Err()
	})
	if err != nil {
		return nil, err
	}
	var out []score.Snapshot
	for _, t := range tenants {
		err := tenancy.Tx(ctx, db, tenancy.ForTenant(t), func(tx *sql.Tx) error {
			rs, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (r.supplier_id) s.body FROM pqr.rating r JOIN pqr.rating_snapshot s ON s.id = r.snapshot
				WHERE r.tenant_id = $1 ORDER BY r.supplier_id, r.computed_at DESC`, t)
			if err != nil {
				return err
			}
			defer rs.Close()
			for rs.Next() {
				var b []byte
				if err := rs.Scan(&b); err != nil {
					return err
				}
				var s score.Snapshot
				if err := json.Unmarshal(b, &s); err != nil {
					return err
				}
				out = append(out, s)
			}
			return rs.Err()
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// RunV5 perturbs and re-scores.
func RunV5(snaps []score.Snapshot, synthetic int, p *score.Profile, m score.Method, runs int, seed uint64) (*V5Report, error) {
	if len(snaps) < 3 || runs < 1 {
		return nil, fmt.Errorf("v5: %d suppliers and %d runs is too few", len(snaps), runs)
	}
	m.B = 1 // point scores only
	scores := func(p *score.Profile, m score.Method) ([]float64, error) {
		out := make([]float64, len(snaps))
		for i, s := range snaps {
			r, err := score.Score(s, p, m)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", s.ID, err)
			}
			out[i] = r.Score
		}
		return out, nil
	}
	base, err := scores(p, m)
	if err != nil {
		return nil, err
	}
	rg := rand.New(rand.NewPCG(seed, 5))
	f := func() float64 { return 0.8 + 0.4*rg.Float64() }
	names := make([]string, 0, len(p.TLS))
	for g := range p.TLS {
		names = append(names, g)
	}
	sort.Strings(names)
	rep := &V5Report{Suppliers: len(snaps), Synthetic: synthetic, Runs: runs, Seed: seed, Method: m.Version, Profile: p.Name + "@" + p.Version}
	for k := 0; k < runs; k++ {
		q, mm := *p, m
		var sum float64
		for d := 1; d <= 6; d++ {
			mm.W[d] = m.W[d] * f()
			sum += mm.W[d]
		}
		for d := 1; d <= 6; d++ {
			mm.W[d] /= sum
		}
		q.TLS = map[string]float64{}
		for _, g := range names {
			q.TLS[g] = math.Min(1, p.TLS[g]*f())
		}
		q.Sig = append([]score.SigRule(nil), p.Sig...)
		for i := range q.Sig {
			q.Sig[i].Level = math.Min(1, q.Sig[i].Level*f())
		}
		q.PQFloor = math.Min(1, p.PQFloor*f())
		got, err := scores(&q, mm)
		if err != nil {
			return nil, err
		}
		tau, err := stats.KendallTauB(base, got)
		if err != nil {
			return nil, err
		}
		rep.Taus = append(rep.Taus, tau)
	}
	sort.Float64s(rep.Taus)
	rep.Median = stats.Median(rep.Taus)
	rep.P5 = rep.Taus[len(rep.Taus)*5/100]
	rep.Min = rep.Taus[0]
	rep.Pass = rep.Median >= V5Target
	return rep, nil
}

// Markdown is the report for the method paper.
func (r *V5Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# V5: sensitivity\n\n%d suppliers", r.Suppliers)
	if r.Synthetic > 0 {
		fmt.Fprintf(&b, " (%d of them synthetic: the monitored portfolio had fewer than 100)", r.Synthetic)
	}
	fmt.Fprintf(&b, "; method %s, profile %s; %d perturbations of the weights and the profile's levels by factors from 0.8 to 1.2, seed %d.\n\n",
		r.Method, r.Profile, r.Runs, r.Seed)
	fmt.Fprintf(&b, "| Kendall's tau-b against the default ordering | |\n|---|---|\n| median | %.3f |\n| 5th percentile | %.3f |\n| minimum | %.3f |\n\n",
		r.Median, r.P5, r.Min)
	verdict := "meets"
	if !r.Pass {
		verdict = "does not meet"
	}
	fmt.Fprintf(&b, "The median %s the target of %.2f.\n", verdict, V5Target)
	return b.String()
}
