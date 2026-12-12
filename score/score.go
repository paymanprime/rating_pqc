package score

import (
	"fmt"
	"math"
	"sort"
	"time"
)

// prepared endpoint and item values; every float product below is wrapped in
// float64(...) so the compiler cannot fuse it into a multiply-add on machines
// that have one, which would change the last bit.
type pe struct{ w, gk, a float64 }
type pi struct {
	v, base, gfr float64 // importance, rubric used, g*f*rho
	perturb      bool
}

func days(a, b time.Time) float64 { return b.Sub(a).Hours() / 24 }

func scopeHit(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

// Score computes a rating. It is pure: same inputs, same bits.
func Score(s Snapshot, p *Profile, m Method) (Rating, error) {
	r := Rating{Method: m.Version, Profile: p.Name + "@" + p.Version, ProfileHash: p.Hash(), Snapshot: s.ID}

	// Sort by identifier so that sums and resampling never depend on input order.
	eps := append([]Endpoint(nil), s.Endpoints...)
	sort.Slice(eps, func(i, j int) bool { return eps[i].ID < eps[j].ID })
	its := append([]Item(nil), s.Items...)
	sort.Slice(its, func(i, j int) bool {
		if its[i].Dim != its[j].Dim {
			return its[i].Dim < its[j].Dim
		}
		return its[i].ID < its[j].ID
	})
	for i := 1; i < len(eps); i++ {
		if eps[i].ID == eps[i-1].ID {
			return r, fmt.Errorf("duplicate endpoint %s", eps[i].ID)
		}
	}

	// Observed dimensions.
	var E []pe
	for i := range eps {
		e := &eps[i]
		if e.KEX == nil {
			r.Findings = append(r.Findings, Finding{Code: "NOOBS", Ref: e.ID})
			continue
		}
		k, fk, err := p.Kappa(e.KEX)
		if err != nil {
			return r, err
		}
		a, fa, err := p.Alpha(e, s.AsOf)
		if err != nil {
			return r, err
		}
		for _, f := range append(fk, fa...) {
			f.Ref = e.ID
			r.Findings = append(r.Findings, f)
		}
		att := e.Attribution
		if e.Declared {
			att = 1
		}
		omega := e.Omega
		if m.DiscoveredOmega > 0 && !e.Declared && !e.Confirmed && omega > m.DiscoveredOmega {
			omega = m.DiscoveredOmega
			r.Findings = append(r.Findings, Finding{Code: "ROLE", Ref: e.ID, Detail: "discovered; role weight 0.3 until a buyer confirms its role"})
		}
		f := freshness(m.Fresh["scan"], days(e.ObservedAt, s.AsOf), true)
		w := float64(float64(omega*att) * f)
		g := 1.0
		if e.Edge && e.OriginLeg < E3 {
			g = m.GammaEdge
		}
		E = append(E, pe{w: w, gk: float64(g * k), a: a})
		if m.MTCFinding && e.MTC != nil {
			r.Findings = append(r.Findings, Finding{Code: "MTCAVAILABLE", Ref: e.ID,
				Detail: fmt.Sprintf("trust anchor %s, log %d, index %d", e.MTC.TrustAnchor, e.MTC.LogNumber, e.MTC.Index)})
		}
	}

	// Authentication assets (method 1.1) join dimension 2 only. A key set is
	// as weak as its weakest key, since any of them can sign.
	var X []pe
	if m.Assets {
		as := append([]Asset(nil), s.Assets...)
		sort.Slice(as, func(i, j int) bool { return as[i].ID < as[j].ID })
		for i := range as {
			x := &as[i]
			if i > 0 && as[i-1].ID == x.ID {
				return r, fmt.Errorf("duplicate asset %s", x.ID)
			}
			if x.Kind != AssetTokenSigning && x.Kind != AssetDNSSEC {
				return r, fmt.Errorf("asset %s: kind %q", x.ID, x.Kind)
			}
			if len(x.Keys) == 0 {
				return r, fmt.Errorf("asset %s: no keys", x.ID)
			}
			a := 1.0
			for _, k := range x.Keys {
				l, err := p.keyLevel(k)
				if err != nil {
					return r, fmt.Errorf("asset %s: %w", x.ID, err)
				}
				if l < a {
					a = l
				}
			}
			if x.Kind == AssetDNSSEC && a > m.DNSSECPenaltyMax && a < m.DNSSECCreditMin {
				r.Findings = append(r.Findings, Finding{Code: "DNSSECNEUTRAL", Ref: x.ID,
					Detail: "signed with an algorithm no worse than an unsigned zone; reported, not scored"})
				continue
			}
			omega := x.Omega
			if m.DiscoveredOmega > 0 && !x.Declared && omega > m.DiscoveredOmega {
				omega = m.DiscoveredOmega
				r.Findings = append(r.Findings, Finding{Code: "ROLE", Ref: x.ID, Detail: "discovered; role weight 0.3 until a buyer declares it"})
			}
			f := freshness(m.Fresh["scan"], days(x.ObservedAt, s.AsOf), true)
			X = append(X, pe{w: float64(omega * f), a: a})
		}
	} else if len(s.Assets) > 0 {
		r.Findings = append(r.Findings, Finding{Code: "ASSETSUNSCORED", Detail: "token-signing and DNSSEC keys are scored from method 1.1; this rating is " + m.Version})
	}

	// Attested dimensions.
	artefactContra := map[string]bool{}
	for _, it := range its {
		if it.Applies && it.Contradicted && it.Artefact != "" {
			artefactContra[it.Artefact] = true
		}
	}
	var D [7][]pi
	for _, it := range its {
		if it.Dim < 3 || it.Dim > 6 {
			return r, fmt.Errorf("item %s: dimension %d", it.ID, it.Dim)
		}
		if !it.Applies {
			continue
		}
		r.Applicable++
		x := pi{v: it.V}
		if it.Answered && it.Grade > E0 {
			r.Covered++
			fr := freshness(m.Fresh[kindFor(&it)], days(it.DatedAt, s.AsOf), it.Active)
			for _, ev := range s.Events {
				if it.DatedAt.Before(ev.Date) && !s.AsOf.Before(ev.Date) && scopeHit(it.Scope, ev.Scope) {
					if it.NoAction {
						fr = 0
						r.Findings = append(r.Findings, Finding{Code: "VOID", Ref: it.ID, Detail: ev.ID, Date: ev.Date})
					} else {
						r.Findings = append(r.Findings, Finding{Code: "RESTATE", Ref: it.ID, Detail: ev.ID, Date: ev.Date})
					}
				}
			}
			rho := 1.0
			if it.Contradicted {
				x.base = 0
				x.perturb = planted == plantContradictedNoise
				r.Findings = append(r.Findings, Finding{Code: "CONTRA", Ref: it.ID})
			} else {
				x.base = it.Rubric
				x.perturb = true
				if artefactContra[it.Artefact] {
					rho = m.RhoContra
				}
			}
			x.gfr = float64(float64(m.G[it.Grade]*fr) * rho)
		}
		D[it.Dim] = append(D[it.Dim], x)
	}

	// Observed response items join dimension 4 at v=2, grade E4.
	resp := append([]Response(nil), s.Responses...)
	sort.Slice(resp, func(i, j int) bool { return resp[i].Event < resp[j].Event })
	nAttested4 := len(D[4])
	for _, o := range resp {
		r.Applicable++
		r.Covered++
		D[4] = append(D[4], pi{v: 2, base: responseRubric(o, s.AsOf), gfr: m.G[E4]})
	}

	point := func(E, X []pe, D [7][]pi) (R float64, S [7]float64) {
		var sw, sk, sa float64
		for _, e := range E {
			sw += e.w
			sk += float64(e.w * e.gk)
			sa += float64(e.w * e.a)
		}
		S[1] = (float64(m.N0*m.Mu1) + sk) / (m.N0 + sw)
		sw2 := sw
		for _, x := range X {
			sw2 += x.w
			sa += float64(x.w * x.a)
		}
		S[2] = (float64(m.N0*m.Mu2) + sa) / (m.N0 + sw2)
		for d := 3; d <= 6; d++ {
			var num, den float64
			for _, x := range D[d] {
				num += float64(float64(x.v*x.base) * x.gfr)
				den += x.v
			}
			if den > 0 {
				S[d] = num / den
			}
		}
		for d := 1; d <= 6; d++ {
			R += float64(m.W[d] * S[d])
		}
		return 100 * R, S
	}
	r.Score, r.S = point(E, X, D)
	r.Observed, r.Attested = split(m, r.S, D, nAttested4)
	if len(E) > 0 {
		var sw, sw2 float64
		for _, e := range E {
			sw += e.w
			sw2 += float64(e.w * e.w)
		}
		if sw2 > 0 {
			r.Neff = sw * sw / sw2
		}
	}
	if r.Applicable > 0 {
		r.Coverage = float64(r.Covered) / float64(r.Applicable)
	}

	// Bootstrap. The sequence of draws depends only on the counts of endpoints
	// and items, never on their values: every resampled item draws its noise
	// whether or not it is used. So each replicate is monotone in every input,
	// and so are its order statistics.
	st := newStream(m.Version, s.ID)
	reps := make([]float64, m.B)
	bE := make([]pe, len(E))
	bX := make([]pe, len(X))
	var bD [7][]pi
	for d := 3; d <= 6; d++ {
		bD[d] = make([]pi, len(D[d]))
	}
	for b := 0; b < m.B; b++ {
		for i := range bE {
			bE[i] = E[st.intn(len(E))]
		}
		for i := range bX { // assets are their own pool; none, no draws
			bX[i] = X[st.intn(len(X))]
		}
		for d := 3; d <= 6; d++ {
			for i := range bD[d] {
				x := D[d][st.intn(len(D[d]))]
				if planted == plantNoiseIfPerturbed && !x.perturb {
					bD[d][i] = x
					continue
				}
				z := st.noise()
				if x.perturb {
					x.base = math.Min(1, math.Max(0, x.base+float64(m.SigmaR*z)))
				}
				bD[d][i] = x
			}
		}
		reps[b], _ = point(bE, bX, bD)
	}
	sort.Float64s(reps)
	r.Lo = reps[int(m.PLo*float64(m.B))]
	r.Hi = reps[int(m.PHi*float64(m.B))]
	r.Band = m.band(r.Lo)
	return r, nil
}

// split divides the point score into its observed part (dimensions 1 and 2,
// and the observed response items in dimension 4) and its attested part
// (answers in dimensions 3 to 6). It reads the score's own terms, so the
// parts sum to the score up to rounding; the score itself is unchanged.
func split(m Method, S [7]float64, D [7][]pi, nAttested4 int) (observed, attested float64) {
	observed = float64(m.W[1]*S[1]) + float64(m.W[2]*S[2])
	for d := 3; d <= 6; d++ {
		var num, numObs, den float64
		for i, x := range D[d] {
			t := float64(float64(x.v*x.base) * x.gfr)
			num += t
			if d == 4 && i >= nAttested4 {
				numObs += t
			}
			den += x.v
		}
		if den == 0 {
			continue
		}
		observed += float64(m.W[d] * (numObs / den))
		attested += float64(m.W[d] * ((num - numObs) / den))
	}
	return 100 * observed, 100 * attested
}

// planted re-creates, in tests only, one of the two bugs planted to test the
// tests (Stage 3 plan, "The tests were tested"; U-12). It is always zero
// outside TestPlantedBugsAreCaught, and zero changes no draw.
var planted int

const (
	plantNoiseIfPerturbed  = 1 // noise drawn only for answered items: the stream depends on the data
	plantContradictedNoise = 2 // contradicted claims left open to noise
)

// responseRubric: 1 within 30 days of the announcement; 1/2 later but before
// enforcement, or still pending before enforcement; 0 if unresolved at enforcement.
func responseRubric(o Response, asOf time.Time) float64 {
	if o.FirstClean != nil {
		if days(o.Announced, *o.FirstClean) <= 30 {
			return 1
		}
		if o.FirstClean.Before(o.Enforced) {
			return 0.5
		}
		return 0
	}
	if asOf.Before(o.Enforced) {
		return 0.5
	}
	return 0
}
