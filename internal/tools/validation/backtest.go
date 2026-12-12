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

// The back-test of method 1.1 (Stage 5 plan, "Back-test and notice"): what
// 1.0 and 1.1 change on the portfolio frozen on 30 April, under each buyer's
// own profile, with the bootstrap at full size so bands are real; the DNSSEC
// incentive check (X-03); and the notice list (X-04): every buyer and
// supplier whose band changes, or whose score moves by more than one point.

// Rated is one buyer's rating of one supplier, as the back-test needs it.
type Rated struct {
	Tenant   string         `json:"tenant"`
	Supplier string         `json:"supplier"`
	Name     string         `json:"name"`
	Profile  string         `json:"profile"` // name@version, as the rating names it
	Snapshot score.Snapshot `json:"snapshot"`
}

// Comparison is one row of the plan's table "Back-test".
type Comparison struct {
	Name       string  `json:"name"`
	N          int     `json:"n"`
	Tau        float64 `json:"tau"`
	MeanAbs    float64 `json:"mean_abs"`
	Median     float64 `json:"median"`
	P5         float64 `json:"p5"`
	P95        float64 `json:"p95"`
	Max        float64 `json:"max"`
	Over1      int     `json:"over_1"`
	BandChange int     `json:"band_changes"`
}

// ZoneCheck is X-03: every signed supplier scored with and without its zone.
type ZoneCheck struct {
	Signed    int     `json:"signed"`    // zones with a current algorithm
	Lowered   int     `json:"lowered"`   // of those, how many lower the score under 1.1 (must be 0)
	Penalised int     `json:"penalised"` // zones with a disallowed algorithm, lowered on purpose
	NaiveLow  int     `json:"naive_lowered"`
	NaiveMin  float64 `json:"naive_worst"`
}

// Notice is one buyer's supplier whose rating the change moves.
type Notice struct {
	Tenant    string          `json:"tenant"`
	Supplier  string          `json:"supplier"`
	Name      string          `json:"name"`
	Profile   string          `json:"profile"`
	From      float64         `json:"from_score"`
	FromBand  string          `json:"from_band"`
	ToScore   float64         `json:"to_score"`
	ToBand    string          `json:"to_band"`
	Findings  []score.Finding `json:"findings"` // what 1.1 reports that 1.0 did not: the causes
	BandMoves bool            `json:"band_moves"`
}

// BacktestReport is the back-test's outcome.
type BacktestReport struct {
	AsOf        time.Time    `json:"as_of"`
	Suppliers   int          `json:"suppliers"`
	Synthetic   int          `json:"synthetic"`
	TokenSets   int          `json:"token_sets"`
	Zones       int          `json:"zones"`
	B           int          `json:"bootstrap"`
	Comparisons []Comparison `json:"comparisons"`
	Zone        ZoneCheck    `json:"zone_check"`
	Notices     []Notice     `json:"notices"`
}

// Pass: no zone signed with a current algorithm lowers a score (M-2).
func (r *BacktestReport) Pass() bool { return r.Zone.Lowered == 0 }

// naive11 is the rejected alternative: every signed zone counted at its level.
func naive11() score.Method {
	m := score.Method11()
	m.Version = "1.1.0-every-zone-counted"
	m.DNSSECPenaltyMax = 1
	return m
}

// Backtest runs the comparisons on a portfolio. b is the bootstrap size
// (the method's 5,000 for the real run; tests use fewer).
func Backtest(port []Rated, synthetic, b int) (*BacktestReport, error) {
	if len(port) < 3 {
		return nil, fmt.Errorf("backtest: %d ratings is too few", len(port))
	}
	r := &BacktestReport{Suppliers: len(port), Synthetic: synthetic, B: b}
	profiles := map[string]*score.Profile{}
	prof := func(name string) (*score.Profile, error) {
		if p, ok := profiles[name]; ok {
			return p, nil
		}
		p, err := score.LookupProfile(name)
		if err != nil {
			return nil, err
		}
		profiles[name] = p
		return p, nil
	}
	nist, err := score.LookupProfile("nist-ir8547")
	if err != nil {
		return nil, err
	}
	for _, x := range port {
		if x.Snapshot.AsOf.After(r.AsOf) {
			r.AsOf = x.Snapshot.AsOf
		}
		for _, a := range x.Snapshot.Assets {
			if a.Kind == score.AssetDNSSEC {
				r.Zones++
			} else {
				r.TokenSets++
			}
		}
	}
	type run struct{ rs []score.Rating }
	score1 := func(m score.Method, nistProfile bool) (run, error) {
		m.B = b
		var out run
		for _, x := range port {
			p := nist
			if !nistProfile {
				var err error
				if p, err = prof(x.Profile); err != nil {
					return out, fmt.Errorf("%s/%s: %w", x.Tenant, x.Supplier, err)
				}
			}
			rt, err := score.Score(x.Snapshot, p, m)
			if err != nil {
				return out, fmt.Errorf("%s/%s: %w", x.Tenant, x.Supplier, err)
			}
			out.rs = append(out.rs, rt)
		}
		return out, nil
	}
	r09, err := score1(score.Method09(), false)
	if err != nil {
		return nil, err
	}
	r10, err := score1(score.Method10(), false)
	if err != nil {
		return nil, err
	}
	r11, err := score1(score.Method11(), false)
	if err != nil {
		return nil, err
	}
	rn, err := score1(naive11(), false)
	if err != nil {
		return nil, err
	}
	rN, err := score1(score.Method11(), true)
	if err != nil {
		return nil, err
	}
	for _, c := range []struct {
		name string
		a, b run
	}{
		{"0.9 to 1.0 (discovered cap)", r09, r10},
		{"1.0 to 1.1", r10, r11},
		{"1.0 to 1.1, every zone counted (rejected)", r10, rn},
		{"1.1, each buyer's profile to NIST IR 8547", r11, rN},
	} {
		cmp, err := compare(c.name, c.a.rs, c.b.rs)
		if err != nil {
			return nil, err
		}
		r.Comparisons = append(r.Comparisons, cmp)
	}
	// The notice list: band changes, or more than a point, from 1.0 to 1.1.
	for i, x := range port {
		a, b := r10.rs[i], r11.rs[i]
		if a.Band == b.Band && math.Abs(b.Score-a.Score) <= 1 {
			continue
		}
		r.Notices = append(r.Notices, Notice{Tenant: x.Tenant, Supplier: x.Supplier, Name: x.Name, Profile: x.Profile,
			From: round2(a.Score), FromBand: a.Band, ToScore: round2(b.Score), ToBand: b.Band, BandMoves: a.Band != b.Band,
			Findings: newFindings(a.Findings, b.Findings)})
	}
	r.Zone, err = zoneCheck(port, prof)
	return r, err
}

func round2(x float64) float64 { return math.Round(x*100) / 100 }

// newFindings: what the later rating reports and the earlier did not.
func newFindings(before, after []score.Finding) []score.Finding {
	seen := map[string]bool{}
	for _, f := range before {
		seen[f.Code+"|"+f.Ref] = true
	}
	var out []score.Finding
	for _, f := range after {
		if !seen[f.Code+"|"+f.Ref] && f.Code != "ASSETSUNSCORED" {
			out = append(out, f)
		}
	}
	return out
}

func compare(name string, a, b []score.Rating) (Comparison, error) {
	c := Comparison{Name: name, N: len(a)}
	xs, ys := make([]float64, len(a)), make([]float64, len(a))
	var d []float64
	var sum float64
	for i := range a {
		xs[i], ys[i] = a[i].Score, b[i].Score
		x := b[i].Score - a[i].Score
		d = append(d, x)
		sum += math.Abs(x)
		if math.Abs(x) > math.Abs(c.Max) {
			c.Max = x
		}
		if math.Abs(x) > 1 {
			c.Over1++
		}
		if a[i].Band != b[i].Band {
			c.BandChange++
		}
	}
	tau, err := stats.KendallTauB(xs, ys)
	if err != nil {
		return c, err
	}
	sort.Float64s(d)
	n := float64(len(d))
	c.Tau, c.MeanAbs, c.Median = tau, sum/n, d[len(d)/2]
	c.P5, c.P95 = d[int(0.05*n)], d[int(0.95*n)]
	return c, nil
}

// zoneCheck scores each supplier with a signed zone with and without it,
// point scores only, under 1.1 and the rejected alternative.
func zoneCheck(port []Rated, prof func(string) (*score.Profile, error)) (ZoneCheck, error) {
	var z ZoneCheck
	m11, mn := score.Method11(), naive11()
	m11.B, mn.B = 1, 1
	for _, x := range port {
		var zone *score.Asset
		unsigned := x.Snapshot
		unsigned.Assets = nil
		for i := range x.Snapshot.Assets {
			a := x.Snapshot.Assets[i]
			if a.Kind == score.AssetDNSSEC {
				zone = &a
			} else {
				unsigned.Assets = append(unsigned.Assets, a)
			}
		}
		if zone == nil {
			continue
		}
		p, err := prof(x.Profile)
		if err != nil {
			return z, err
		}
		disallowed := false
		for _, k := range zone.Keys {
			if l, err := p.KeyLevel(k); err == nil && l == 0 {
				disallowed = true
			}
		}
		if disallowed {
			z.Penalised++
			continue
		}
		z.Signed++
		for _, c := range []struct {
			m   score.Method
			cnt *int
		}{{m11, &z.Lowered}, {mn, &z.NaiveLow}} {
			with, err := score.Score(x.Snapshot, p, c.m)
			if err != nil {
				return z, err
			}
			without, err := score.Score(unsigned, p, c.m)
			if err != nil {
				return z, err
			}
			if d := with.Score - without.Score; d < -1e-9 {
				*c.cnt++
				if c.m.Version == mn.Version && d < z.NaiveMin {
					z.NaiveMin = d
				}
			}
		}
	}
	return z, nil
}

// Portfolio11 is the synthetic portfolio with what method 1.1 adds (Stage 5
// plan, "The portfolio"): buyers declare 70% of heavy endpoints and 20% of
// light ones; 60% of suppliers have token keys (RSA-2048 70%, P-256 15%,
// RSA-4096 8%, ML-DSA-65 5%, RSA-1024 2%); 30% have a signed zone (P-256 55%,
// RSA-2048 35%, Ed25519 7%, RSA/SHA-1 3%). The V5 generator is unchanged.
func Portfolio11(n int, seed uint64, asOf time.Time) []Rated {
	ra := rand.New(rand.NewPCG(11, seed))
	pick := func(ws []float64) int {
		u := ra.Float64()
		for i, w := range ws {
			if u < w {
				return i
			}
			u -= w
		}
		return len(ws) - 1
	}
	tokKeys := []score.Key{{Alg: "rsa", Bits: 2048}, {Alg: "ecdsa", Param: "P-256"}, {Alg: "rsa", Bits: 4096},
		{Alg: "ml-dsa", Param: "ML-DSA-65"}, {Alg: "rsa", Bits: 1024}}
	tokW := []float64{0.70, 0.15, 0.08, 0.05, 0.02}
	zoneKeys := []score.Key{{Alg: "ecdsa", Param: "P-256"}, {Alg: "rsa", Bits: 2048}, {Alg: "ed25519"}, {Alg: "rsa", Bits: 2048, SHA1: true}}
	zoneW := []float64{0.55, 0.35, 0.07, 0.03}
	var out []Rated
	for i, s := range Synthetic(n, seed, asOf) {
		for j := range s.Endpoints {
			e := &s.Endpoints[j]
			e.Declared = (e.Omega >= 0.6 && ra.Float64() < 0.7) || (e.Omega < 0.6 && ra.Float64() < 0.2)
		}
		if ra.Float64() < 0.6 {
			s.Assets = append(s.Assets, score.Asset{ID: "oidc:idp", Kind: score.AssetTokenSigning, Omega: 0.6, Declared: ra.Float64() < 0.5,
				ObservedAt: asOf, Keys: []score.Key{tokKeys[pick(tokW)]}})
		}
		if ra.Float64() < 0.3 {
			s.Assets = append(s.Assets, score.Asset{ID: "dnssec:zone", Kind: score.AssetDNSSEC, Omega: 0.3, Declared: true,
				ObservedAt: asOf, Keys: []score.Key{zoneKeys[pick(zoneW)]}})
		}
		out = append(out, Rated{Tenant: "synthetic", Supplier: fmt.Sprintf("synthetic-%03d", i), Name: s.ID,
			Profile: score.DefaultProfile, Snapshot: s})
	}
	return out
}

// FrozenPortfolio reads, for every tenant with ratings on, the latest rating
// of each supplier made at or before asOf (the 30 April snapshot), with the
// snapshot and profile it was made with, each as its tenant's system principal.
func FrozenPortfolio(ctx context.Context, db *sql.DB, asOf time.Time) ([]Rated, error) {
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
	var out []Rated
	for _, t := range tenants {
		err := tenancy.Tx(ctx, db, tenancy.ForTenant(t), func(tx *sql.Tx) error {
			rs, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (r.supplier_id) r.supplier_id::text, coalesce(NULLIF(ts.label, ''), s.name), r.profile, b.body
				FROM pqr.rating r JOIN pqr.rating_snapshot b ON b.id = r.snapshot JOIN pqr.supplier s ON s.id = r.supplier_id
				JOIN pqr.tenant_supplier ts ON ts.tenant_id = r.tenant_id AND ts.supplier_id = r.supplier_id
				WHERE r.tenant_id = $1 AND r.computed_at <= $2 ORDER BY r.supplier_id, r.computed_at DESC`, t, asOf)
			if err != nil {
				return err
			}
			defer rs.Close()
			for rs.Next() {
				x := Rated{Tenant: t}
				var body []byte
				if err := rs.Scan(&x.Supplier, &x.Name, &x.Profile, &body); err != nil {
					return err
				}
				if err := json.Unmarshal(body, &x.Snapshot); err != nil {
					return err
				}
				out = append(out, x)
			}
			return rs.Err()
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Markdown is the published back-test.
func (r *BacktestReport) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Method 1.1 back-test\n\nPortfolio as of %s: %d ratings", r.AsOf.UTC().Format("2 January 2006"), r.Suppliers)
	if r.Synthetic > 0 {
		fmt.Fprintf(&b, " (%d synthetic)", r.Synthetic)
	}
	fmt.Fprintf(&b, "; %d token-signing key sets; %d signed zones. Bootstrap %d resamples, so bands are real.\n\n", r.TokenSets, r.Zones, r.B)
	b.WriteString("| Comparison | tau | mean abs change | 5th to 95th | largest | more than 1 point | bands changed |\n|---|---|---|---|---|---|---|\n")
	for _, c := range r.Comparisons {
		fmt.Fprintf(&b, "| %s | %.3f | %.2f | %+.2f to %+.2f | %+.2f | %d | %d of %d |\n", c.Name, c.Tau, c.MeanAbs, c.P5, c.P95, c.Max, c.Over1, c.BandChange, c.N)
	}
	fmt.Fprintf(&b, "\n## Signing a zone never lowers a score (X-03)\n\n%d ratings have a zone signed with a current algorithm. Under 1.1, %d of them score lower than the same supplier unsigned. ",
		r.Zone.Signed, r.Zone.Lowered)
	fmt.Fprintf(&b, "Counting every zone at its algorithm's level (rejected) would lower %d (worst %+.2f). %d zones signed with a disallowed algorithm are lowered on purpose.\n\n",
		r.Zone.NaiveLow, r.Zone.NaiveMin, r.Zone.Penalised)
	fmt.Fprintf(&b, "## Notice list (X-04)\n\n%d buyer-supplier pairs: the band changes, or the score moves by more than one point, from 1.0 to 1.1.\n\n", len(r.Notices))
	if len(r.Notices) > 0 {
		b.WriteString("| Buyer | Supplier | 1.0 | 1.1 | Causes |\n|---|---|---|---|---|\n")
		for _, n := range r.Notices {
			var causes []string
			for _, f := range n.Findings {
				causes = append(causes, f.Code+" "+f.Ref)
			}
			fmt.Fprintf(&b, "| %s | %s | %.2f %s | %.2f %s | %s |\n", n.Tenant, n.Name, n.From, n.FromBand, n.ToScore, n.ToBand, strings.Join(causes, "; "))
		}
	}
	b.WriteString("\nThe bootstrap's seed names the method version, so a lower bound can move by about 0.15 between versions where the point score does not; that is seed noise, not a method effect.\n")
	return b.String()
}
