package score

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// Problem is one finding about a custom profile. Errors block activation;
// warnings need the tenant administrator's acknowledgement.
type Problem struct {
	Error bool
	Rule  string
	Text  string
}

func (p Problem) String() string {
	k := "warning"
	if p.Error {
		k = "error"
	}
	return fmt.Sprintf("%s %s: %s", k, p.Rule, p.Text)
}

// probeKeys are the signature keys every profile must be able to level.
var probeKeys = []Key{{Alg: "rsa", Bits: 1024}, {Alg: "rsa", Bits: 2048}, {Alg: "rsa", Bits: 3072}, {Alg: "rsa", Bits: 4096},
	{Alg: "rsa", Bits: 8192}, {Alg: "ecdsa", Param: "P-256"}, {Alg: "ecdsa", Param: "P-384"}, {Alg: "ecdsa", Param: "P-521"},
	{Alg: "ed25519"}, {Alg: "ed448"}, {Alg: "ml-dsa", Param: "ML-DSA-44"}, {Alg: "ml-dsa", Param: "ML-DSA-65"},
	{Alg: "ml-dsa", Param: "ML-DSA-87"}, {Alg: "slh-dsa", Param: "SLH-DSA-SHA2-128s"}, {Alg: "lms"}, {Alg: "xmss"},
	{Alg: "composite", Param: "ML-DSA-65-ECDSA-P384"}, {Alg: "dsa"}}

// hybridOver pairs each hybrid with the classical group or method inside it.
var hybridOverTLS = [][2]string{{"X25519MLKEM768", "X25519"}, {"SecP256r1MLKEM768", "P-256"}, {"SecP384r1MLKEM1024", "P-384"}}
var hybridOverSSH = [][2]string{{"mlkem768x25519-sha256", "curve25519-sha256"}, {"mlkem768nistp256-sha256", "ecdh-sha2-nistp256"},
	{"mlkem1024nistp384-sha384", "ecdh-sha2-nistp384"}, {"sntrup761x25519-sha512", "curve25519-sha256"},
	{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"}}

// ValidateProfile checks a tenant's custom profile against the default one
// it was derived from. The rules keep three promises of the method whatever
// the levels: every observation can be scored; a level is a number in [0,1];
// and no step towards post-quantum cryptography lowers a score.
func ValidateProfile(c, base *Profile, tenantSlug string) []Problem {
	var ps []Problem
	add := func(err bool, rule, f string, a ...any) { ps = append(ps, Problem{err, rule, fmt.Sprintf(f, a...)}) }
	if !strings.HasPrefix(c.Name, "custom/"+tenantSlug+"/") || c.Version == "" {
		add(true, "name", "a custom profile is named custom/%s/<name> and has a version", tenantSlug)
	}
	in01 := func(what string, v float64) {
		if math.IsNaN(v) || v < 0 || v > 1 {
			add(true, "range", "%s level %v is outside [0, 1]", what, v)
		}
	}
	// Coverage: everything the default profile can level.
	for _, g := range sortedKeys(base.TLS) {
		if v, ok := c.TLS[g]; !ok {
			add(true, "coverage", "TLS group %s has no level", g)
		} else {
			in01("TLS "+g, v)
		}
	}
	for _, a := range sortedKeys(base.SSH) {
		if v, ok := c.SSH[a]; !ok {
			add(true, "coverage", "SSH method %s has no level", a)
		} else {
			in01("SSH "+a, v)
		}
	}
	for _, a := range c.SSHOrder {
		if _, ok := c.SSH[a]; !ok {
			add(true, "coverage", "client method %s has no level", a)
		}
	}
	lv := map[string]float64{}
	for _, k := range probeKeys {
		l, err := c.keyLevel(k)
		if err != nil {
			add(true, "coverage", "%v", err)
			continue
		}
		in01("key "+keyName(k), l)
		lv[keyName(k)] = l
	}
	for _, r := range c.Sig {
		in01("signature rule "+r.Alg+" "+r.Param, r.Level)
	}
	in01("pq_supported_floor", c.PQFloor)

	// Monotonicity: a hybrid never scores below the classical group inside it.
	minHybrid := 1.0
	for _, p := range hybridOverTLS {
		h, okh := c.TLS[p[0]]
		cl, okc := c.TLS[p[1]]
		if okh && okc && h < cl {
			add(true, "monotone", "TLS %s (%.2f) is below %s (%.2f): adding post-quantum key exchange would lower a score", p[0], h, p[1], cl)
		}
		if okh && h < minHybrid {
			minHybrid = h
		}
	}
	for _, p := range hybridOverSSH {
		h, okh := c.SSH[p[0]]
		cl, okc := c.SSH[p[1]]
		if okh && okc && h < cl {
			add(true, "monotone", "SSH %s (%.2f) is below %s (%.2f)", p[0], h, p[1], cl)
		}
	}
	// The floor for "hybrid supported, classical chosen" must not beat choosing the hybrid.
	if c.PQFloor > minHybrid {
		add(true, "floor", "pq_supported_floor %.2f exceeds the lowest hybrid level %.2f: supporting a hybrid without choosing it would beat choosing it", c.PQFloor, minHybrid)
	}
	// A post-quantum signature key is never below a classical one it replaces.
	maxClassical, minPQ := 0.0, 1.0
	for _, k := range probeKeys {
		l, ok := lv[keyName(k)]
		if !ok {
			continue
		}
		switch k.Alg {
		case "ml-dsa", "slh-dsa", "lms", "xmss", "composite":
			minPQ = math.Min(minPQ, l)
		case "dsa":
		default:
			maxClassical = math.Max(maxClassical, l)
		}
	}
	if minPQ < maxClassical {
		add(true, "monotone", "a post-quantum signature key (%.2f) scores below a classical one (%.2f): replacing a key would lower a score", minPQ, maxClassical)
	}
	// Dated rules can only lower a level, after they are announced.
	for _, r := range c.Dated {
		if r.Effective.Before(r.FlagFrom) {
			add(true, "dated", "rule %s takes effect before it is flagged", r.ID)
		}
		in01("dated rule "+r.ID, r.AlphaAfter)
		if l, err := c.keyLevel(Key{Alg: r.CAAlg, Param: r.CAParam, CA: true}); err == nil && r.AlphaAfter > l {
			add(true, "dated", "rule %s would raise %s %s from %.2f to %.2f", r.ID, r.CAAlg, r.CAParam, l, r.AlphaAfter)
		}
	}
	// Warnings: orderings a buyer may choose deliberately, but should mean to.
	ladder := func(names ...string) {
		for i := 1; i < len(names); i++ {
			if lv[names[i]] < lv[names[i-1]] {
				add(false, "order", "%s (%.2f) is below %s (%.2f)", names[i], lv[names[i]], names[i-1], lv[names[i-1]])
			}
		}
	}
	ladder("rsa-1024", "rsa-2048", "rsa-3072", "rsa-4096", "rsa-8192")
	ladder("ecdsa P-256", "ecdsa P-384")
	ladder("ml-dsa ML-DSA-44", "ml-dsa ML-DSA-65", "ml-dsa ML-DSA-87")
	for _, g := range sortedKeys(base.TLS) {
		if v, ok := c.TLS[g]; ok && math.Abs(v-base.TLS[g]) > 0.5 {
			add(false, "distance", "TLS %s moves from %.2f to %.2f", g, base.TLS[g], v)
		}
	}
	return ps
}

// UpgradeCheck scores a one-endpoint snapshot before and after each single
// step towards post-quantum cryptography, and reports any step that lowers
// the score. It tests the profile through the engine itself, so it also
// catches interactions the rule list above does not name.
func UpgradeCheck(c *Profile, m Method) []Problem {
	asOf := time.Date(2028, 1, 3, 0, 0, 0, 0, time.UTC)
	ep := func(kex *KEX, chain ...Key) Snapshot {
		return Snapshot{ID: "upgrade", AsOf: asOf, Endpoints: []Endpoint{{ID: "e", Omega: 1, Attribution: 1, Declared: true,
			ObservedAt: asOf, KEX: kex, Chain: chain}}}
	}
	rsa := Key{Alg: "rsa", Bits: 2048}
	steps := []struct {
		name     string
		from, to Snapshot
	}{
		{"X25519 to X25519MLKEM768", ep(&KEX{Protocol: "tls", Group: "X25519"}, rsa), ep(&KEX{Protocol: "tls", Group: "X25519MLKEM768"}, rsa)},
		{"X25519 to X25519 with hybrid supported", ep(&KEX{Protocol: "tls", Group: "X25519"}, rsa), ep(&KEX{Protocol: "tls", Group: "X25519", PQSupported: true}, rsa)},
		{"hybrid supported to hybrid chosen", ep(&KEX{Protocol: "tls", Group: "X25519", PQSupported: true}, rsa), ep(&KEX{Protocol: "tls", Group: "X25519MLKEM768"}, rsa)},
		{"P-384 to SecP384r1MLKEM1024", ep(&KEX{Protocol: "tls", Group: "P-384"}, rsa), ep(&KEX{Protocol: "tls", Group: "SecP384r1MLKEM1024"}, rsa)},
		{"SSH curve25519 only to curve25519 and mlkem768x25519", ep(&KEX{Protocol: "ssh", Offered: []string{"curve25519-sha256"}}, Key{Alg: "ed25519"}),
			ep(&KEX{Protocol: "ssh", Offered: []string{"mlkem768x25519-sha256", "curve25519-sha256"}}, Key{Alg: "ed25519"})},
		{"RSA-2048 chain to ML-DSA-65 chain", ep(&KEX{Protocol: "tls", Group: "X25519MLKEM768"}, rsa, Key{Alg: "rsa", Bits: 2048, CA: true}),
			ep(&KEX{Protocol: "tls", Group: "X25519MLKEM768"}, Key{Alg: "ml-dsa", Param: "ML-DSA-65"}, Key{Alg: "ml-dsa", Param: "ML-DSA-65", CA: true})},
	}
	m.B = 1
	var ps []Problem
	for _, s := range steps {
		a, err1 := Score(s.from, c, m)
		b, err2 := Score(s.to, c, m)
		if err1 != nil || err2 != nil {
			ps = append(ps, Problem{true, "upgrade", fmt.Sprintf("%s: %v %v", s.name, err1, err2)})
			continue
		}
		if b.Score < a.Score-1e-9 {
			ps = append(ps, Problem{true, "upgrade", fmt.Sprintf("%s lowers the score from %.2f to %.2f", s.name, a.Score, b.Score)})
		}
	}
	return ps
}

func keyName(k Key) string {
	switch {
	case k.Bits > 0:
		return fmt.Sprintf("%s-%d", k.Alg, k.Bits)
	case k.Param != "":
		return k.Alg + " " + k.Param
	}
	return k.Alg
}

func sortedKeys(m map[string]float64) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
