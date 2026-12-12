package classify

import (
	"crypto/x509"
	"math/rand"
	"os"
	"strconv"
	"testing"
)

// TestRandomHierarchies builds random CA graphs with random key types, random
// cross-certificates and random expiry, then checks two properties: every chain
// Go's verifier finds is among the enumerator's valid paths (differential), and
// the class agrees with a direct count over the decisive path set (definition).
func TestRandomHierarchies(t *testing.T) {
	rng := rand.New(rand.NewSource(20261210))
	kinds := []string{"p256", "p384"}
	trials, classes := 150, map[Class]int{}
	if n, err := strconv.Atoi(os.Getenv("PQR_RANDOM_TRIALS")); err == nil && n > 0 {
		trials = n // the nightly run uses more; the seed stays fixed so a failure reproduces
	}
	for trial := 0; trial < trials; trial++ {
		r1 := newRoot(t, "R1", kinds[rng.Intn(2)])
		r2 := newRoot(t, "R2", kinds[rng.Intn(2)])
		cas := []*ca{r1, r2}
		var pool []*x509.Certificate
		n := 2 + rng.Intn(4)
		for i := 0; i < n; i++ {
			parent := cas[rng.Intn(len(cas))]
			na := d(2030, 1, 1)
			if rng.Intn(5) == 0 {
				na = d(2027, 2, 1) // some CAs expire before the cutoff
			}
			c := newCA(t, "CA"+string(rune('A'+i)), kinds[rng.Intn(2)], parent, na)
			cas = append(cas, c)
			pool = append(pool, c.cert)
			if rng.Intn(3) == 0 { // a cross-certificate from another CA
				other := cas[rng.Intn(len(cas)-1)]
				if other != parent {
					pool = append(pool, cross(t, c, other, d(2030, 1, 1)))
				}
			}
		}
		issuer := cas[2+rng.Intn(n)]
		na := d(2027, 6, 1)
		if rng.Intn(4) == 0 {
			na = d(2027, 3, 1)
		}
		in := Input{Leaf: leaf(t, "r.test", kinds[rng.Intn(2)], issuer, na), Pool: pool,
			Anchors: anchors(r1, r2), DNSName: "r.test", Now: now}
		res := Classify(in, ChromeP256)
		classes[res.Class]++

		roots, inter := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(r1.cert)
		roots.AddCert(r2.cert)
		for _, c := range pool {
			inter.AddCert(c)
		}
		chains, err := in.Leaf.Verify(x509.VerifyOptions{DNSName: "r.test", Roots: roots, Intermediates: inter,
			CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		if (err == nil) != (len(res.ValidNow) > 0) {
			t.Fatalf("trial %d: Go verify err=%v but enumerator found %d valid paths", trial, err, len(res.ValidNow))
		}
		for _, ch := range chains {
			nrm := Normalise(ch, in.Anchors)
			hit := false
			for _, p := range res.ValidNow {
				if equal(p, nrm) {
					hit = true
				}
			}
			if !hit {
				t.Fatalf("trial %d: Go chain of length %d missing from enumerator", trial, len(ch))
			}
		}
		// Recompute the class from the definitions, independently of Classify's switch.
		if len(res.ValidNow) == 0 {
			if res.Class != 'E' {
				t.Fatalf("trial %d: want E", trial)
			}
			continue
		}
		q := res.ValidNow
		outlives := !in.Leaf.NotAfter.Before(ChromeP256.Cutoff)
		if outlives && len(res.ValidAtCut) > 0 {
			q = res.ValidAtCut
		}
		allBad, noneBad := true, true
		for _, p := range q {
			b := false
			for _, c := range p[1:] {
				if ChromeP256.BadCAKey(c) {
					b = true
				}
			}
			allBad = allBad && b
			noneBad = noneBad && !b
		}
		want := ClassD
		switch {
		case allBad && outlives:
			want = 'B'
		case allBad:
			want = 'C'
		case noneBad:
			want = 'A'
		}
		if res.Class != want {
			t.Fatalf("trial %d: class %c, definition says %c", trial, res.Class, want)
		}
	}
	t.Logf("%d random hierarchies; classes seen: A=%d B=%d C=%d D=%d E=%d", trials,
		classes['A'], classes['B'], classes['C'], classes['D'], classes['E'])
}
