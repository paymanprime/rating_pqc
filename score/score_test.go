package score

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/hello"
)

func profile(t testing.TB) *Profile {
	p, err := LookupProfile(DefaultProfile)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func snapshot(t testing.TB, name string) Snapshot {
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func near(t *testing.T, what string, got, want, tol float64) {
	t.Helper()
	if math.Abs(got-want) > tol {
		t.Errorf("%s = %.6f, want %.6f (tolerance %g)", what, got, want, tol)
	}
}

func r1(x float64) float64 { return math.Round(x*10) / 10 }

// TestProfileCoversEveryName: in every shipped profile, every group the
// Stage 2 codec can report, every SSH method a current or recent OpenSSH can
// offer, and every key type the probes report must have a level. A name with
// no level stops scoring, so a gap here is an outage, not a default.
func TestProfileCoversEveryName(t *testing.T) {
	ps, err := Profiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 4 {
		t.Fatalf("%d profiles, want cnsa-aligned, web-pki-2027, nist-ir8547 and the superseded nist-transition", len(ps))
	}
	var tls []string
	for _, g := range hello.Known {
		tls = append(tls, g.String())
	}
	// `ssh -Q kex` from OpenSSH 9.6p1, the RFC 10042 names, and the OpenSSH 10 client default list.
	ssh := []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256",
		"diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha1",
		"diffie-hellman-group-exchange-sha256", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"curve25519-sha256", "curve25519-sha256@libssh.org", "sntrup761x25519-sha512@openssh.com",
		"sntrup761x25519-sha512", "mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"}
	keys := []Key{{Alg: "ed448"}, {Alg: "rsa", Bits: 1024}, {Alg: "rsa", Bits: 2048}, {Alg: "rsa", Bits: 3072},
		{Alg: "rsa", Bits: 4096}, {Alg: "ecdsa", Param: "P-256"}, {Alg: "ecdsa", Param: "P-384"}, {Alg: "ecdsa", Param: "P-521"},
		{Alg: "ed25519"}, {Alg: "ml-dsa", Param: "ML-DSA-44"}, {Alg: "ml-dsa", Param: "ML-DSA-65"}, {Alg: "ml-dsa", Param: "ML-DSA-87"},
		{Alg: "slh-dsa", Param: "SLH-DSA-SHA2-128s"}, {Alg: "lms"}, {Alg: "xmss"}, {Alg: "composite", Param: "ML-DSA-44-Ed25519"}, {Alg: "dsa"}}
	for name, p := range ps {
		for _, g := range tls {
			if _, ok := p.TLS[g]; !ok {
				t.Errorf("%s: TLS group %s has no level", name, g)
			}
		}
		for _, a := range append(append([]string(nil), ssh...), p.SSHOrder...) {
			if _, ok := p.SSH[a]; !ok {
				t.Errorf("%s: SSH method %s has no level", name, a)
			}
		}
		for _, k := range keys {
			if _, err := p.keyLevel(k); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		for g, l := range p.TLS {
			if l < 0 || l > 1 {
				t.Errorf("%s: TLS %s level %v", name, g, l)
			}
		}
		if len(p.Dated) == 0 || p.Dated[0].ID != "chrome-p256-ca" {
			t.Errorf("%s: the browser rule is missing", name)
		}
		t.Logf("%s %s hash %s", p.Name, p.Version, p.Hash())
	}
}

// TestWorkedExample: the 5 December plan's worked example, Tables 13 and 14.
func TestWorkedExample(t *testing.T) {
	p, m := profile(t), Method09()
	r, err := Score(snapshot(t, "worked.json"), p, m)
	if err != nil {
		t.Fatal(err)
	}
	near(t, "S1", r.S[1], 0.4092, 5e-5)
	near(t, "S2", r.S[2], 0.2427, 5e-5)
	near(t, "S3", r.S[3], 0.5000, 5e-5)
	near(t, "S4", r.S[4], 0.4964, 5e-5)
	near(t, "S5", r.S[5], 0.3400, 5e-5)
	near(t, "S6", r.S[6], 0.2600, 5e-5)
	near(t, "R", r1(r.Score), 37.7, 0)
	near(t, "n_eff", math.Round(r.Neff*10)/10, 4.2, 0)
	if r.Covered != 27 || r.Applicable != 31 {
		t.Errorf("coverage %d of %d, want 27 of 31", r.Covered, r.Applicable)
	}
	// The plan's reference bootstrap (Python, another generator) gave 32 to 41.
	if r.Lo < 31 || r.Lo > 33 || r.Hi < 40 || r.Hi > 42 {
		t.Errorf("interval %.2f..%.2f, want about 32..41", r.Lo, r.Hi)
	}
	if r.Band != "E" {
		t.Errorf("band %s, want E (lower bound below 35)", r.Band)
	}
	t.Logf("worked example: R=%.4f S=%.4f interval %.4f..%.4f band %s coverage %d/%d n_eff %.2f",
		r.Score, r.S[1:], r.Lo, r.Hi, r.Band, r.Covered, r.Applicable, r.Neff)
}

func TestOutsideInAndAfterFixes(t *testing.T) {
	p, m := profile(t), Method09()
	r, err := Score(snapshot(t, "worked_outside_in.json"), p, m)
	if err != nil {
		t.Fatal(err)
	}
	near(t, "outside-in R", r1(r.Score), 17.2, 0)
	near(t, "outside-in S4", r.S[4], 1.0/7, 1e-12)
	t.Logf("outside-in: R=%.4f interval %.2f..%.2f band %s coverage %d/%d", r.Score, r.Lo, r.Hi, r.Band, r.Covered, r.Applicable)

	f, err := Score(snapshot(t, "worked_after_fixes.json"), p, m)
	if err != nil {
		t.Fatal(err)
	}
	near(t, "after S1", f.S[1], 0.6371, 5e-5)
	near(t, "after S2", f.S[2], 0.4067, 5e-5)
	near(t, "after R", r1(f.Score), 46.7, 0)
	t.Logf("after fixes: R=%.4f interval %.2f..%.2f band %s", f.Score, f.Lo, f.Hi, f.Band)
}

// TestStructuralBound: a supplier that submits nothing cannot exceed
// 100(W1+W2+W4*2/(n+2)): 48 for n=8 agility questions, 50 for n=4. The bound is
// reached with perfect observations and a prompt observed response.
func TestStructuralBound(t *testing.T) {
	p, m := profile(t), Method09()
	for _, n := range []int{8, 4} {
		s := snapshot(t, "worked_outside_in.json")
		var its []Item
		for _, it := range s.Items {
			if it.Dim != 4 {
				its = append(its, it)
			}
		}
		for i := 0; i < n; i++ {
			its = append(its, Item{ID: "AG" + string(rune('a'+i)), Dim: 4, V: 1, Applies: true})
		}
		s.Items = its
		for i := range s.Endpoints {
			s.Endpoints[i].KEX = &KEX{Protocol: "tls", Group: "SecP384r1MLKEM1024"}
			s.Endpoints[i].Chain = []Key{{Alg: "ml-dsa", Param: "ML-DSA-87"}, {Alg: "ml-dsa", Param: "ML-DSA-87", CA: true}}
			s.Endpoints[i].OriginLeg = E4
		}
		clean := s.Responses[0].Announced.Add(24 * time.Hour)
		s.Responses[0].FirstClean = &clean
		r, err := Score(s, p, m)
		if err != nil {
			t.Fatal(err)
		}
		bound := 100 * (m.W[1] + m.W[2] + m.W[4]*2/float64(n+2))
		if r.Score > bound+1e-9 || r.Hi > bound+1e-9 {
			t.Errorf("n=%d: score %.3f (hi %.3f) exceeds bound %.3f", n, r.Score, r.Hi, bound)
		}
		t.Logf("n=%d: bound %.1f; silent supplier with perfect observations scores %.2f (prior shrinkage keeps it below)", n, bound, r.Score)
	}
}

// TestChromeRule: the day the dated rule takes effect, browser-facing chains
// with a P-256 CA key lose their signature level.
func TestChromeRule(t *testing.T) {
	p, m := profile(t), Method09()
	s := snapshot(t, "worked.json")
	for i := range s.Endpoints {
		s.Endpoints[i].ObservedAt = time.Date(2027, 3, 14, 12, 0, 0, 0, time.UTC)
	}
	s.AsOf = time.Date(2027, 3, 14, 23, 59, 59, 0, time.UTC)
	before, _ := Score(s, p, m)
	s.AsOf = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	after, _ := Score(s, p, m)
	near(t, "S2 before", before.S[2], 0.2427, 5e-5)
	near(t, "S2 after", after.S[2], (0.25+0.5045)/4.23, 1e-9)
	t.Logf("15 March: S2 %.4f -> %.4f, R %.1f -> %.1f", before.S[2], after.S[2], before.Score, after.Score)
}

// TestEventVoidsNoActionClaim: a letter of 28 November saying no change is
// needed is void after the 3 December announcement.
func TestEventVoidsNoActionClaim(t *testing.T) {
	p, m := profile(t), Method09()
	s := snapshot(t, "worked.json")
	base, _ := Score(s, p, m)
	for i := range s.Items {
		if s.Items[i].ID == "C1" {
			s.Items[i].DatedAt = time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
			s.Items[i].NoAction = true
			s.Items[i].Scope = []string{"ca-key:ecdsa-p256"}
		}
	}
	r, _ := Score(s, p, m)
	near(t, "S5 drop", base.S[5]-r.S[5], 0.6/15, 1e-12)
	found := false
	for _, f := range r.Findings {
		found = found || (f.Code == "VOID" && f.Ref == "C1")
	}
	if !found {
		t.Error("no VOID finding")
	}
}

// TestContradiction: the contradicted claim scores zero; other claims resting
// on the same artefact have reliability 0.5.
func TestContradiction(t *testing.T) {
	p, m := profile(t), Method09()
	s := snapshot(t, "worked.json")
	base, _ := Score(s, p, m)
	for i := range s.Items {
		if s.Items[i].ID == "L1" {
			s.Items[i].Contradicted = true
		}
	}
	r, _ := Score(s, p, m)
	near(t, "S3 drop", base.S[3]-r.S[3], 0.85/5, 1e-12)     // L1 lost
	near(t, "S6 drop", base.S[6]-r.S[6], 0.5*0.85/5, 1e-12) // I2 on cbom-1 halved
	if r.Score >= base.Score || r.Lo > base.Lo || r.Hi > base.Hi {
		t.Error("a contradiction raised something")
	}
}

func TestFreshnessAndBand(t *testing.T) {
	m := Method09()
	near(t, "scan 30 days", freshness(m.Fresh["scan"], 30, true), 0.25, 0)
	near(t, "statement 90 days", freshness(m.Fresh["statement"], 90, true), 0.5, 0)
	near(t, "document 30 days", freshness(m.Fresh["document"], 30, true), 1, 0)
	near(t, "module cert lapsed", freshness(m.Fresh["module-cert"], 10, false), 0, 0)
	for _, c := range []struct {
		lo   float64
		want string
	}{{34.96, "D"}, {34.94, "E"}, {79.95, "A"}, {64.9, "C"}, {50, "C"}, {0, "E"}} {
		if g := m.band(c.lo); g != c.want {
			t.Errorf("band(%v) = %s, want %s", c.lo, g, c.want)
		}
	}
}

// randomSnapshot draws a valid snapshot for property tests.
func randomSnapshot(rg *rand.Rand, id string) Snapshot {
	groups := []string{"X25519", "P-256", "P-384", "X25519MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"}
	keys := []Key{{Alg: "rsa", Bits: 2048}, {Alg: "rsa", Bits: 4096}, {Alg: "ecdsa", Param: "P-256"}, {Alg: "ecdsa", Param: "P-384"}, {Alg: "ml-dsa", Param: "ML-DSA-65"}}
	asOf := time.Date(2027, 1, 20, 0, 0, 0, 0, time.UTC)
	s := Snapshot{ID: id, AsOf: asOf}
	for i, n := 0, 1+rg.IntN(8); i < n; i++ {
		e := Endpoint{ID: string(rune('a' + i)), Omega: []float64{1, 0.6, 0.3, 0.1}[rg.IntN(4)], Attribution: 0.5 + rg.Float64()/2,
			ObservedAt: asOf.Add(-time.Duration(rg.IntN(20*24)) * time.Hour), Edge: rg.IntN(2) == 0, BrowserFacing: rg.IntN(2) == 0,
			KEX: &KEX{Protocol: "tls", Group: groups[rg.IntN(len(groups))], PQSupported: rg.IntN(3) == 0}}
		e.Chain = []Key{keys[rg.IntN(len(keys))], keys[rg.IntN(len(keys))]}
		e.Chain[1].CA = true
		s.Endpoints = append(s.Endpoints, e)
	}
	for d := 3; d <= 6; d++ {
		for i, n := 0, 1+rg.IntN(8); i < n; i++ {
			it := Item{ID: string(rune('a'+d)) + string(rune('a'+i)), Dim: d, V: 1, Applies: rg.IntN(8) != 0}
			if rg.IntN(3) != 0 {
				it.Answered, it.Rubric, it.Grade = true, []float64{0, 0.5, 1}[rg.IntN(3)], Grade(rg.IntN(5))
				it.DatedAt = asOf.Add(-time.Duration(rg.IntN(400*24)) * time.Hour)
				it.Artefact = []string{"x", "y", "z"}[rg.IntN(3)]
			}
			s.Items = append(s.Items, it)
		}
	}
	s.Responses = []Response{{Event: "e", Announced: asOf.Add(-60 * 24 * time.Hour), Enforced: asOf.Add(50 * 24 * time.Hour)}}
	return s
}

func notLower(t testing.TB, what string, a, b Rating) {
	t.Helper()
	if b.Score < a.Score-1e-9 || b.Lo < a.Lo-1e-9 || b.Hi < a.Hi-1e-9 {
		t.Fatalf("%s lowered the rating: %.4f/%.4f/%.4f -> %.4f/%.4f/%.4f", what, a.Score, a.Lo, a.Hi, b.Score, b.Lo, b.Hi)
	}
}

// TestProperties checks the method's promises on 300 random snapshots.
func TestProperties(t *testing.T) { checkProperties(t) }

func checkProperties(t testing.TB) {
	p, m := profile(t), Method09()
	m.B = 600 // properties hold for every B; fewer resamples keep the test quick
	rg := rand.New(rand.NewPCG(1, 2))
	for n := 0; n < 300; n++ {
		s := randomSnapshot(rg, "prop"+string(rune('A'+n%26))+string(rune('A'+n/26)))
		r, err := Score(s, p, m)
		if err != nil {
			t.Fatal(err)
		}
		if r.Score < 0 || r.Score > 100 || r.Lo < 0 || r.Hi > 100 || r.Lo > r.Hi {
			t.Fatalf("out of range: %+v", r)
		}
		// Deterministic.
		if r2, _ := Score(s, p, m); !reflect.DeepEqual(r, r2) {
			t.Fatal("two runs differ")
		}
		// Order of inputs changes nothing.
		sh := s
		sh.Endpoints = append([]Endpoint(nil), s.Endpoints...)
		sh.Items = append([]Item(nil), s.Items...)
		rg.Shuffle(len(sh.Endpoints), func(i, j int) { sh.Endpoints[i], sh.Endpoints[j] = sh.Endpoints[j], sh.Endpoints[i] })
		rg.Shuffle(len(sh.Items), func(i, j int) { sh.Items[i], sh.Items[j] = sh.Items[j], sh.Items[i] })
		if r2, _ := Score(sh, p, m); !reflect.DeepEqual(r, r2) {
			t.Fatal("reordering inputs changed the rating")
		}
		// Raising one rubric level or one grade never lowers anything.
		for i := range s.Items {
			it := s.Items[i]
			if !it.Applies || !it.Answered {
				continue
			}
			up := s
			up.Items = append([]Item(nil), s.Items...)
			if it.Rubric < 1 {
				up.Items[i].Rubric += 0.5
				r2, _ := Score(up, p, m)
				notLower(t, "raising a rubric level", r, r2)
				up.Items[i].Rubric = it.Rubric
			}
			if it.Grade < E4 {
				up.Items[i].Grade++
				r2, _ := Score(up, p, m)
				notLower(t, "raising a grade", r, r2)
			}
			// A contradiction never raises anything.
			c := s
			c.Items = append([]Item(nil), s.Items...)
			c.Items[i].Contradicted = true
			r3, _ := Score(c, p, m)
			notLower(t, "removing a contradiction", r3, r)
			break
		}
		// A better observed group on one endpoint never lowers anything.
		for i := range s.Endpoints {
			if l := p.TLS[s.Endpoints[i].KEX.Group]; l < 1 {
				up := s
				up.Endpoints = append([]Endpoint(nil), s.Endpoints...)
				k := *s.Endpoints[i].KEX
				k.Group = "SecP384r1MLKEM1024"
				up.Endpoints[i].KEX = &k
				r2, _ := Score(up, p, m)
				notLower(t, "a better group", r, r2)
				break
			}
		}
		// Changing the level of a group no endpoint uses changes nothing.
		used := map[string]bool{}
		for _, e := range s.Endpoints {
			used[e.KEX.Group] = true
		}
		q := *p
		q.TLS = map[string]float64{}
		for g, l := range p.TLS {
			q.TLS[g] = l
			if !used[g] {
				q.TLS[g] = 1 - l
			}
		}
		r4, _ := Score(s, &q, m)
		if r4.Score != r.Score || r4.Lo != r.Lo || r4.Hi != r.Hi {
			t.Fatal("an unused level changed the rating")
		}
	}
}

// TestProfileHash: the hash is over the canonical form, so layout does not matter,
// and unknown fields are refused rather than silently ignored.
func TestProfileHash(t *testing.T) {
	b, _ := profileFiles.ReadFile("profiles/cnsa-aligned.json")
	p1, _ := LoadProfile(b)
	var v map[string]any
	json.Unmarshal(b, &v)
	b2, _ := json.MarshalIndent(v, "", "      ")
	p2, err := LoadProfile(b2)
	if err != nil || p1.Hash() != p2.Hash() {
		t.Fatalf("hash depends on layout: %v", err)
	}
	if _, err := LoadProfile([]byte(`{"profile":"x","version":"1","tls_groups":{}}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	t.Logf("cnsa-aligned 0.9.0 hash %s", p1.Hash())
}

func TestTriage(t *testing.T) {
	p, m := profile(t), Method09()
	s := snapshot(t, "worked.json")
	r, _ := Score(s, p, m)
	svc := Service{Supplier: "payroll", Tier: 1, Flows: []Flow{{Endpoint: "api", X: 7}, {Endpoint: "login", X: 7}}}
	pl, err := Triage(svc, s, r, p, Buyer{Z: 10})
	if err != nil {
		t.Fatal(err)
	}
	if pl.Class != "T0" || !strings.HasPrefix(pl.Reason, "api") {
		t.Errorf("worked example: %+v, want T0 on api", pl)
	}
	// Without browser-facing P-256 chains: login has kappa 0.10, x=7, y=4, z=10: margin -1 -> T1.
	for i := range s.Endpoints {
		s.Endpoints[i].BrowserFacing = false
	}
	if pl, _ = Triage(svc, s, r, p, Buyer{Z: 10}); pl.Class != "T1" || pl.Reason != "login" {
		t.Errorf("want T1 on login, got %+v", pl)
	}
	// z=12 removes the harvest exposure; tier 1 with coverage 27/31 is not T2; no roadmap date -> T3.
	if pl, _ = Triage(svc, s, r, p, Buyer{Z: 12}); pl.Class != "T3" {
		t.Errorf("want T3, got %+v", pl)
	}
	d := time.Date(2028, 6, 30, 0, 0, 0, 0, time.UTC)
	svc.RoadmapDate, svc.RoadmapGrade = &d, E2
	if pl, _ = Triage(svc, s, r, p, Buyer{Z: 12}); pl.Class != "T4" {
		t.Errorf("want T4, got %+v", pl)
	}
	ps := []Placement{{"b", "T3", "", 0.2}, {"a", "T0", "", 0.1}, {"c", "T3", "", 0.5}, {"d", "T3", "", 0.5}}
	Order(ps)
	if ps[0].Supplier != "a" || ps[1].Supplier != "c" || ps[2].Supplier != "d" || ps[3].Supplier != "b" {
		t.Errorf("order %+v", ps)
	}
}

func BenchmarkScoreWorked(b *testing.B) {
	p, m := profile(b), Method09()
	s := snapshot(b, "worked.json")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Score(s, p, m); err != nil {
			b.Fatal(err)
		}
	}
}

// TestZeroInEveryReplicate: a contradicted or unanswered claim is worth zero
// in every bootstrap replicate, not only in the point estimate. With no
// endpoints and no other items, every replicate equals the prior-only score.
func TestZeroInEveryReplicate(t *testing.T) { checkZero(t) }

func checkZero(t testing.TB) {
	p, m := profile(t), Method09()
	asOf := time.Date(2027, 1, 20, 0, 0, 0, 0, time.UTC)
	for _, it := range []Item{
		{ID: "q", Dim: 3, V: 1, Applies: true, Answered: true, Rubric: 1, Grade: E3, DatedAt: asOf, Contradicted: true},
		{ID: "q", Dim: 3, V: 1, Applies: true},
	} {
		r, err := Score(Snapshot{ID: "z", AsOf: asOf, Items: []Item{it}}, p, m)
		if err != nil {
			t.Fatal(err)
		}
		want := 100 * (m.W[1]*m.Mu1 + m.W[2]*m.Mu2)
		if r.Score != want || r.Lo != want || r.Hi != want {
			t.Errorf("%+v: %.4f %.4f..%.4f, want %.4f throughout", it, r.Score, r.Lo, r.Hi, want)
		}
	}
}

// TestBitsAcrossMachines pins the exact bits of the worked example. It must
// pass unchanged on amd64 and arm64 (run with GOARCH=arm64 under emulation),
// because a supplier may recompute its rating on any machine.
func TestBitsAcrossMachines(t *testing.T) {
	p, m := profile(t), Method09()
	r, err := Score(snapshot(t, "worked.json"), p, m)
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprintf("%016x %016x %016x", math.Float64bits(r.Score), math.Float64bits(r.Lo), math.Float64bits(r.Hi))
	t.Logf("bits %s", got)
	if want := "4042dd7c345bc875 40400eeeb9ec26cb 40447563c163c3fe"; got != want {
		t.Fatalf("bits %s, want %s", got, want)
	}
}

// TestPlantedBugsAreCaught: the tests were tested (U-12). Each planted bug
// must fail the check the plan says caught it.
func TestPlantedBugsAreCaught(t *testing.T) {
	defer func() { planted = 0 }()
	for _, c := range []struct {
		bug   int
		name  string
		check func(testing.TB)
	}{
		{plantNoiseIfPerturbed, "noise drawn only for answered items", checkProperties},
		{plantContradictedNoise, "contradicted claims left open to noise", checkZero},
	} {
		planted = c.bug
		if !fails(c.check) {
			t.Errorf("planted bug not caught: %s", c.name)
		}
	}
	planted = 0
	for _, check := range []func(testing.TB){checkProperties, checkZero} {
		if fails(check) {
			t.Error("a check fails with no bug planted")
		}
	}
}

// recorder notes a failure instead of failing the test that runs the check.
type recorder struct {
	testing.TB
	failed bool
}

func (r *recorder) Helper()               {}
func (r *recorder) Logf(string, ...any)   {}
func (r *recorder) Errorf(string, ...any) { r.failed = true }
func (r *recorder) Error(...any)          { r.failed = true }
func (r *recorder) Fatal(...any)          { r.failed = true; runtime.Goexit() }
func (r *recorder) Fatalf(string, ...any) { r.failed = true; runtime.Goexit() }
func (r *recorder) FailNow()              { r.failed = true; runtime.Goexit() }

func fails(check func(testing.TB)) bool {
	r := &recorder{}
	done := make(chan struct{})
	go func() { defer close(done); check(r) }()
	<-done
	return r.failed
}
