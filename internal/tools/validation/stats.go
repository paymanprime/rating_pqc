// Package validation holds Stage 3's validation tools (Stage 3 plan,
// "Validation in Stage 3"): V2, attribution precision by confidence class,
// and V4, the stability of scores when nothing changes. "admin v2" and
// "admin v4" run them inside the VPC.
package validation

import (
	"errors"
	"math"
)

// Z95 is the two-sided 95% normal quantile.
const Z95 = 1.959963984540054

// Wilson is the 95% Wilson score interval for k successes in n trials.
func Wilson(k, n int) (lo, hi float64) {
	if n == 0 {
		return 0, 1
	}
	p := float64(k) / float64(n)
	z2 := Z95 * Z95
	nn := float64(n)
	centre := p + z2/(2*nn)
	margin := Z95 * math.Sqrt(p*(1-p)/nn+z2/(4*nn*nn))
	d := 1 + z2/nn
	return (centre - margin) / d, (centre + margin) / d
}

// Kappa is Cohen's kappa for two labellers' yes/no labels of the same items,
// with its large-sample standard error.
func Kappa(a, b []bool) (k, se float64, err error) {
	if len(a) != len(b) || len(a) == 0 {
		return 0, 0, errors.New("validation: kappa needs two equal, non-empty label lists")
	}
	n := float64(len(a))
	var agree, ya, yb float64
	for i := range a {
		if a[i] == b[i] {
			agree++
		}
		if a[i] {
			ya++
		}
		if b[i] {
			yb++
		}
	}
	po := agree / n
	pe := (ya/n)*(yb/n) + (1-ya/n)*(1-yb/n)
	if pe == 1 {
		return 1, 0, nil
	}
	k = (po - pe) / (1 - pe)
	se = math.Sqrt(po * (1 - po) / (n * (1 - pe) * (1 - pe)))
	return k, se, nil
}

// ICC is the one-way random-effects intraclass correlation, ICC(1,1), of k
// repeated scores for each of several subjects: how much of the variance is
// between suppliers rather than within one supplier's repeats.
func ICC(scores [][]float64) (float64, error) {
	n := len(scores)
	if n < 2 {
		return 0, errors.New("validation: ICC needs at least two subjects")
	}
	k := len(scores[0])
	if k < 2 {
		return 0, errors.New("validation: ICC needs at least two scores per subject")
	}
	var grand float64
	for _, s := range scores {
		if len(s) != k {
			return 0, errors.New("validation: every subject needs the same number of scores")
		}
		for _, x := range s {
			grand += x
		}
	}
	grand /= float64(n * k)
	var ssb, ssw float64
	for _, s := range scores {
		var m float64
		for _, x := range s {
			m += x
		}
		m /= float64(k)
		ssb += float64(k) * (m - grand) * (m - grand)
		for _, x := range s {
			ssw += (x - m) * (x - m)
		}
	}
	msb := ssb / float64(n-1)
	msw := ssw / float64(n*(k-1))
	if msb+float64(k-1)*msw == 0 {
		return 1, nil
	}
	return (msb - msw) / (msb + float64(k-1)*msw), nil
}

// Span is a series' largest minus its smallest value.
func Span(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	lo, hi := xs[0], xs[0]
	for _, x := range xs {
		lo, hi = math.Min(lo, x), math.Max(hi, x)
	}
	return hi - lo
}
