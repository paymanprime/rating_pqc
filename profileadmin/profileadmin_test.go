package profileadmin

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/score"
)

func load(t *testing.T, f string) *score.Profile {
	p, err := score.LookupProfile(strings.TrimSuffix(f, ".json"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func clone(t *testing.T, p *score.Profile, name string) *score.Profile {
	b, _ := json.Marshal(p)
	q, err := score.LoadProfile(b)
	if err != nil {
		t.Fatal(err)
	}
	q.Name, q.Version = name, "1.0.0"
	return q
}

func check(c, base *score.Profile) []score.Problem {
	return append(score.ValidateProfile(c, base, "bank1"), score.UpgradeCheck(c, score.Method11())...)
}

func rules(ps []score.Problem, errorsOnly bool) string {
	var r []string
	for _, p := range ps {
		if p.Error || !errorsOnly {
			r = append(r, p.Rule)
		}
	}
	return strings.Join(r, ",")
}

// TestOurProfilesPass: the rules must accept our own published profiles, or
// the rules are wrong.
func TestOurProfilesPass(t *testing.T) {
	base := load(t, "cnsa-aligned.json")
	for _, f := range []string{"cnsa-aligned.json", "nist-ir8547.json"} {
		c := clone(t, load(t, f), "custom/bank1/"+strings.TrimSuffix(f, ".json"))
		if ps := check(c, base); !Ready(ps) {
			t.Errorf("%s: %v", f, ps)
		}
	}
}

func TestCustomProfiles(t *testing.T) {
	base := load(t, "cnsa-aligned.json")
	cases := []struct {
		name     string
		edit     func(p *score.Profile)
		ready    bool
		expect   string // rules that must appear
		upgrades int    // upgrade steps that fail (plan, Table "Nine test profiles")
	}{
		{"strict bank profile", func(p *score.Profile) {
			for _, g := range []string{"X25519", "P-256", "P-384", "P-521", "x448", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"} {
				p.TLS[g] = 0.05
			}
			p.TLS["X25519MLKEM768"], p.TLS["SecP256r1MLKEM768"] = 1, 1
			p.PQFloor = 0.3
		}, true, "", 0},
		{"classical above its hybrid", func(p *score.Profile) { p.TLS["X25519"] = 0.9 }, false, "monotone", 2},
		{"floor above the hybrids", func(p *score.Profile) { p.PQFloor = 0.95 }, false, "floor", 1},
		{"ML-DSA below RSA-3072", func(p *score.Profile) {
			for i := range p.Sig {
				if p.Sig[i].Alg == "ml-dsa" {
					p.Sig[i].Level = 0.3
				}
			}
		}, false, "monotone", 1},
		{"dated rule that raises", func(p *score.Profile) { p.Dated[0].AlphaAfter = 0.9 }, false, "dated", 0},
		{"group missing", func(p *score.Profile) { delete(p.TLS, "P-384") }, false, "coverage", 1},
		{"level out of range", func(p *score.Profile) { p.SSH["curve25519-sha256"] = 1.2 }, false, "range", 1},
		{"RSA-4096 below RSA-3072 (allowed, flagged)", func(p *score.Profile) {
			p.Sig = append([]score.SigRule{{Alg: "rsa", MinBits: 4096, Level: 0.3}}, p.Sig...)
		}, true, "order", 0},
		{"wrong name", func(p *score.Profile) { p.Name = "cnsa-aligned" }, false, "name", 0},
	}
	for _, c := range cases {
		p := clone(t, base, "custom/bank1/test")
		c.edit(p)
		ps := check(p, base)
		got := rules(ps, false)
		if Ready(ps) != c.ready || (c.expect != "" && !strings.Contains(got, c.expect)) {
			t.Errorf("%s: ready %v, problems %v", c.name, Ready(ps), ps)
		}
		upg := 0
		for _, x := range ps {
			if x.Rule == "upgrade" {
				upg++
			}
		}
		t.Logf("%-44s ready %-5v rules [%s]; %d upgrade steps fail", c.name, Ready(ps), got, upg)
		if upg != c.upgrades {
			t.Errorf("%s: %d upgrade steps fail, the plan's table says %d", c.name, upg, c.upgrades)
		}
	}
}

// synthetic is a small portfolio for the preview: endpoints with the groups
// and chains we see in practice, and a few attested items.
func synthetic(n int) []score.Snapshot {
	rg := rand.New(rand.NewPCG(6, 2028))
	asOf := time.Date(2028, 1, 3, 0, 0, 0, 0, time.UTC)
	groups := []string{"X25519", "X25519", "P-256", "P-384", "X25519MLKEM768", "X25519MLKEM768", "SecP384r1MLKEM1024"}
	keys := []score.Key{{Alg: "rsa", Bits: 2048}, {Alg: "rsa", Bits: 4096}, {Alg: "ecdsa", Param: "P-256"}, {Alg: "ecdsa", Param: "P-384"}}
	var out []score.Snapshot
	for i := 0; i < n; i++ {
		s := score.Snapshot{ID: fmt.Sprintf("s%03d", i), AsOf: asOf}
		for j, k := 0, 2+rg.IntN(6); j < k; j++ {
			e := score.Endpoint{ID: fmt.Sprint("e", j), Omega: []float64{1, 0.6, 0.3}[rg.IntN(3)], Attribution: 1, Declared: true, ObservedAt: asOf,
				KEX:   &score.KEX{Protocol: "tls", Group: groups[rg.IntN(len(groups))], PQSupported: rg.IntN(4) == 0},
				Chain: []score.Key{keys[rg.IntN(4)], keys[rg.IntN(4)]}}
			e.Chain[1].CA = true
			s.Endpoints = append(s.Endpoints, e)
		}
		for j := 0; j < 10; j++ {
			it := score.Item{ID: fmt.Sprintf("q%02d", j), Dim: 3 + j%4, V: 1, Applies: true}
			if rg.Float64() < 0.6 {
				it.Answered, it.Rubric, it.Grade, it.DatedAt = true, []float64{0, 0.5, 1}[rg.IntN(3)], score.Grade(1+rg.IntN(3)), asOf
			}
			s.Items = append(s.Items, it)
		}
		out = append(out, s)
	}
	return out
}

func TestPreview(t *testing.T) {
	base := load(t, "cnsa-aligned.json")
	strict := clone(t, base, "custom/bank1/strict")
	for _, g := range []string{"X25519", "P-256", "P-384", "P-521", "x448", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"} {
		strict.TLS[g] = 0.05
	}
	strict.TLS["X25519MLKEM768"], strict.TLS["SecP256r1MLKEM768"] = 1, 1
	strict.PQFloor = 0.3
	m := score.Method11()
	start := time.Now()
	p, err := Run(synthetic(300), base, strict, m)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("preview of a strict profile on 300 suppliers in %.1fs: tau %.3f, mean change %+.2f, band changes %d; largest move %s %.2f -> %.2f (%s -> %s)",
		time.Since(start).Seconds(), p.Tau, p.MeanDelta, p.BandChanges, p.Movers[0].Supplier, p.Movers[0].Before, p.Movers[0].After, p.Movers[0].BandBefore, p.Movers[0].Now)
	if p.Tau < 0.5 || p.Tau > 1 {
		t.Errorf("tau %.3f", p.Tau)
	}
	same, _ := Run(synthetic(50), base, clone(t, base, "custom/bank1/copy"), m)
	if same.Tau != 1 || same.BandChanges != 0 || same.MeanDelta != 0 {
		t.Errorf("an identical profile changed something: %+v", same)
	}
}
