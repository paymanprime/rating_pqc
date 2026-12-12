package score

import (
	"math"
	"testing"
	"time"
)

func nistProfile(t testing.TB) *Profile {
	p, err := LookupProfile("nist-ir8547")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestNISTProfileCoversEveryName: the NIST IR 8547 profile has a level for
// every name the CNSA-aligned profile has, so either can score any snapshot
// (Stage 5 plan, "The NIST IR 8547 profile").
func TestNISTProfileCoversEveryName(t *testing.T) {
	c, n := profile(t), nistProfile(t)
	for g := range c.TLS {
		if _, ok := n.TLS[g]; !ok {
			t.Errorf("TLS group %s has no NIST level", g)
		}
	}
	for a := range c.SSH {
		if _, ok := n.SSH[a]; !ok {
			t.Errorf("SSH method %s has no NIST level", a)
		}
	}
	for _, k := range []Key{{Alg: "ed448"}, {Alg: "rsa", Bits: 1024}, {Alg: "rsa", Bits: 2048}, {Alg: "rsa", Bits: 4096},
		{Alg: "ecdsa", Param: "P-256"}, {Alg: "ecdsa", Param: "P-384"}, {Alg: "ecdsa", Param: "P-521"}, {Alg: "ed25519"},
		{Alg: "ml-dsa", Param: "ML-DSA-44"}, {Alg: "ml-dsa", Param: "ML-DSA-65"}, {Alg: "ml-dsa", Param: "ML-DSA-87"},
		{Alg: "slh-dsa"}, {Alg: "lms"}, {Alg: "xmss"}, {Alg: "composite"}, {Alg: "dsa"}, {Alg: "rsa", Bits: 2048, SHA1: true}} {
		if _, err := n.keyLevel(k); err != nil {
			t.Error(err)
		}
	}
	// The schedule: every classical algorithm alike; every NIST post-quantum
	// algorithm at 1; what is already disallowed at 0.
	for _, c := range []struct {
		k    Key
		want float64
	}{{Key{Alg: "ecdsa", Param: "P-384"}, 0.20}, {Key{Alg: "rsa", Bits: 4096}, 0.20}, {Key{Alg: "ed25519"}, 0.20},
		{Key{Alg: "ml-dsa", Param: "ML-DSA-44"}, 1}, {Key{Alg: "rsa", Bits: 1024}, 0}, {Key{Alg: "dsa"}, 0}, {Key{Alg: "rsa", Bits: 2048, SHA1: true}, 0}} {
		if l, _ := n.keyLevel(c.k); l != c.want {
			t.Errorf("%+v: level %.2f, want %.2f", c.k, l, c.want)
		}
	}
	if n.TLS["X25519MLKEM768"] != 1 || n.TLS["SecP384r1MLKEM1024"] != 1 || n.TLS["X25519Kyber768Draft00"] != 0.6 || n.TLS["P-384"] != 0.2 {
		t.Error("NIST levels for key establishment differ from the plan")
	}
	for _, name := range ProfileNames() {
		if name == "nist-transition" {
			t.Error("the superseded profile is still offered")
		}
	}
	if _, err := LookupProfile("nist-transition"); err != nil {
		t.Error("the superseded profile must still load, for recomputation")
	}
}

func base11(asOf time.Time) Snapshot {
	return Snapshot{ID: "t11", AsOf: asOf, Endpoints: []Endpoint{
		{ID: "api", Omega: 1, Attribution: 1, Declared: true, ObservedAt: asOf,
			KEX: &KEX{Protocol: "tls", Group: "X25519MLKEM768"}, Chain: []Key{{Alg: "ecdsa", Param: "P-384"}, {Alg: "ecdsa", Param: "P-384", CA: true}}},
		{ID: "found", Omega: 1, Attribution: 0.9, ObservedAt: asOf,
			KEX: &KEX{Protocol: "tls", Group: "X25519"}, Chain: []Key{{Alg: "rsa", Bits: 2048}, {Alg: "rsa", Bits: 2048, CA: true}}},
	}}
}

func hasFinding(r Rating, code, ref string) bool {
	for _, f := range r.Findings {
		if f.Code == code && (ref == "" || f.Ref == ref) {
			return true
		}
	}
	return false
}

// TestMethod11Assets: the engine cases of the Stage 5 plan's table "Method
// 1.1 engine tests" (X-02).
func TestMethod11Assets(t *testing.T) {
	asOf := time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)
	p := profile(t)
	plain, _ := Score(base11(asOf), p, Method11())
	with := func(a ...Asset) Rating {
		s := base11(asOf)
		s.Assets = a
		r, err := Score(s, p, Method11())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	tok := func(k ...Key) Asset {
		return Asset{ID: "idp", Kind: AssetTokenSigning, Omega: 0.6, Declared: true, ObservedAt: asOf, Keys: k}
	}
	zone := func(k Key) Asset {
		return Asset{ID: "zone", Kind: AssetDNSSEC, Omega: 0.3, Declared: true, ObservedAt: asOf, Keys: []Key{k}}
	}
	if r := with(tok(Key{Alg: "ml-dsa", Param: "ML-DSA-65"})); r.S[2] <= plain.S[2] {
		t.Errorf("ML-DSA-65 token keys should raise S2: %.4f <= %.4f", r.S[2], plain.S[2])
	}
	if r := with(tok(Key{Alg: "rsa", Bits: 1024})); r.S[2] >= plain.S[2] {
		t.Errorf("RSA-1024 token keys should lower S2: %.4f >= %.4f", r.S[2], plain.S[2])
	}
	// A key set with ML-DSA-65 and RSA-1024 scores as RSA-1024.
	both := with(tok(Key{Alg: "ml-dsa", Param: "ML-DSA-65"}, Key{Alg: "rsa", Bits: 1024}))
	weak := with(tok(Key{Alg: "rsa", Bits: 1024}))
	near(t, "a key set is as weak as its weakest key", both.Score, weak.Score, 0)
	// A zone signed with ECDSA P-256 is neutral, and says so.
	r := with(zone(Key{Alg: "ecdsa", Param: "P-256"}))
	near(t, "DNSSEC with ECDSA P-256 is neutral", r.Score, plain.Score, 0)
	near(t, "neutral zone, lower bound", r.Lo, plain.Lo, 0)
	if !hasFinding(r, "DNSSECNEUTRAL", "zone") {
		t.Error("no DNSSECNEUTRAL finding")
	}
	if r := with(zone(Key{Alg: "rsa", Bits: 2048, SHA1: true})); r.S[2] >= plain.S[2] {
		t.Error("a zone signed with RSA/SHA-1 should lower S2")
	}
	if r := with(zone(Key{Alg: "ml-dsa", Param: "ML-DSA-44"})); r.S[2] <= plain.S[2] {
		t.Error("a zone signed with ML-DSA should raise S2")
	}
	// A discovered identity provider counts at role weight 0.3 at most.
	disc := tok(Key{Alg: "rsa", Bits: 1024})
	disc.Declared = false
	capped := with(disc)
	low := tok(Key{Alg: "rsa", Bits: 1024})
	low.Omega = 0.3
	near(t, "discovered asset capped at 0.3", capped.Score, with(low).Score, 1e-12)
	if !hasFinding(capped, "ROLE", "idp") {
		t.Error("no ROLE finding for a discovered asset")
	}
	// Observed plus attested is the score, assets included.
	near(t, "observed + attested", weak.Observed+weak.Attested, weak.Score, 1e-9)

	// Earlier methods ignore assets: 1.0 and 0.9 give the same bits, and say why.
	for _, m := range []Method{Method09(), Method10()} {
		s := base11(asOf)
		s.Assets = []Asset{tok(Key{Alg: "rsa", Bits: 1024})}
		got, _ := Score(s, p, m)
		want, _ := Score(base11(asOf), p, m)
		if math.Float64bits(got.Score) != math.Float64bits(want.Score) || math.Float64bits(got.Lo) != math.Float64bits(want.Lo) ||
			math.Float64bits(got.Hi) != math.Float64bits(want.Hi) {
			t.Errorf("method %s read assets", m.Version)
		}
		if !hasFinding(got, "ASSETSUNSCORED", "") {
			t.Errorf("method %s: no ASSETSUNSCORED finding", m.Version)
		}
	}
	// Errors: unknown kind, no keys, duplicate identifiers, a key the profile has no term for.
	for _, bad := range [][]Asset{
		{{ID: "x", Kind: "saml", Omega: 1, ObservedAt: asOf, Keys: []Key{{Alg: "ed25519"}}}},
		{{ID: "x", Kind: AssetDNSSEC, Omega: 1, ObservedAt: asOf}},
		{tok(Key{Alg: "ed25519"}), tok(Key{Alg: "ed25519"})},
		{tok(Key{Alg: "gost"})},
	} {
		s := base11(asOf)
		s.Assets = bad
		if _, err := Score(s, p, Method11()); err == nil {
			t.Errorf("accepted bad assets %+v", bad)
		}
	}
}

// TestMethod11NoAssetsNoDraws: with no assets the bootstrap draws exactly what
// 1.0 draws, so a 1.1 rating of a snapshot without assets differs from 1.0's
// only through the seed, which names the method version.
func TestMethod11NoAssetsNoDraws(t *testing.T) {
	s := snapshot(t, "worked.json")
	p := profile(t)
	m10, m11 := Method10(), Method11()
	m11.Version = m10.Version // same seed
	a, err := Score(s, p, m10)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Score(s, p, m11)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range [][2]float64{{a.Score, b.Score}, {a.Lo, b.Lo}, {a.Hi, b.Hi}} {
		if math.Float64bits(x[0]) != math.Float64bits(x[1]) {
			t.Fatalf("1.1 without assets differs from 1.0: %v", x)
		}
	}
}

// TestMethod11Monotone: a stronger token-signing key never lowers the score
// or its lower bound, across 40 random snapshots and six steps (X-02).
func TestMethod11Monotone(t *testing.T) {
	asOf := time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)
	p := profile(t)
	m := Method11()
	m.B = 400
	ladder := []Key{{Alg: "rsa", Bits: 1024}, {Alg: "ecdsa", Param: "P-256"}, {Alg: "rsa", Bits: 2048},
		{Alg: "ecdsa", Param: "P-384"}, {Alg: "ml-dsa", Param: "ML-DSA-65"}, {Alg: "ml-dsa", Param: "ML-DSA-87"}}
	for i := 0; i < 40; i++ {
		prev := Rating{Score: math.Inf(-1), Lo: math.Inf(-1)}
		for _, k := range ladder {
			s := base11(asOf)
			s.ID = "mono" + string(rune('A'+i))
			s.Endpoints[1].Omega = 0.1 + 0.02*float64(i)
			s.Assets = []Asset{{ID: "idp", Kind: AssetTokenSigning, Omega: 0.6, Declared: i%2 == 0, ObservedAt: asOf, Keys: []Key{k}}}
			r, err := Score(s, p, m)
			if err != nil {
				t.Fatal(err)
			}
			if r.Score < prev.Score-1e-12 || r.Lo < prev.Lo-1e-12 {
				t.Fatalf("snapshot %d: key %+v lowered the rating: %.4f/%.4f after %.4f/%.4f", i, k, r.Score, r.Lo, prev.Score, prev.Lo)
			}
			prev = r
		}
	}
}

// TestMethod11MTC: an MTC is reported from 1.1 and earns nothing.
func TestMethod11MTC(t *testing.T) {
	asOf := time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)
	p := profile(t)
	s := base11(asOf)
	plain, _ := Score(s, p, Method11())
	s.Endpoints[0].MTC = &MTC{TrustAnchor: "32473.1", LogNumber: 3, Index: 12345}
	r, _ := Score(s, p, Method11())
	if !hasFinding(r, "MTCAVAILABLE", "api") {
		t.Error("no MTCAVAILABLE finding")
	}
	near(t, "an MTC earns no credit", r.Score, plain.Score, 0)
	r10, _ := Score(s, p, Method10())
	if hasFinding(r10, "MTCAVAILABLE", "") {
		t.Error("method 1.0 reported an MTC")
	}
}

// TestWorkedExample11: the 5 December worked example under 1.1 (Stage 5
// plan, "Back-test and notice"). With no assets it scores 37.73, as under
// 0.9 and 1.0. Given an RS256 identity provider (RSA-2048) and a P-256 zone
// it scores 38.00, band E; under the NIST IR 8547 profile, 39.58.
func TestWorkedExample11(t *testing.T) {
	s := snapshot(t, "worked.json")
	r, err := Score(s, profile(t), Method11())
	if err != nil {
		t.Fatal(err)
	}
	near(t, "worked example, 1.1, no assets", r1(r.Score*10)/10, 37.73, 0.006)
	s.Assets = []Asset{
		{ID: "idp", Kind: AssetTokenSigning, Omega: 0.6, Declared: true, ObservedAt: s.AsOf, Keys: []Key{{Alg: "rsa", Bits: 2048}}},
		{ID: "zone", Kind: AssetDNSSEC, Omega: 0.3, Declared: true, ObservedAt: s.AsOf, Keys: []Key{{Alg: "ecdsa", Param: "P-256"}}},
	}
	r, err = Score(s, profile(t), Method11())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("worked example, 1.1 with idp and zone: %.2f [%.2f, %.2f] band %s observed %.2f attested %.2f S2 %.4f",
		r.Score, r.Lo, r.Hi, r.Band, r.Observed, r.Attested, r.S[2])
	near(t, "worked example, 1.1 with idp and zone", r.Score, 38.00, 0.005)
	near(t, "its lower bound", r.Lo, 32.36, 0.005)
	near(t, "its upper bound", r.Hi, 41.26, 0.005)
	if r.Band != "E" || !hasFinding(r, "DNSSECNEUTRAL", "zone") {
		t.Errorf("band %s; findings %v", r.Band, r.Findings)
	}
	n, err := Score(s, nistProfile(t), Method11())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("worked example, 1.1 with idp and zone, NIST IR 8547: %.2f [%.2f, %.2f] band %s", n.Score, n.Lo, n.Hi, n.Band)
	near(t, "worked example under the NIST profile", n.Score, 39.58, 0.005)
}
