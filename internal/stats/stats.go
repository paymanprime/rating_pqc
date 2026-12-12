// Package stats holds the agreement and rank statistics Stage 4's
// validation and the agent bake-off use: weighted kappa for ordinal levels
// (V3, the bake-off), Kendall's tau-b (V5), and percentile bootstrap
// intervals for them.
package stats

import (
	"errors"
	"math"
	"sort"
)

// WeightedKappa is Cohen's weighted kappa for two raters' ordinal ratings,
// each an index 0..k-1 of k ordered categories, with quadratic weights
// (disagreement (i-j)^2) or, if linear, |i-j|.
func WeightedKappa(a, b []int, k int, linear bool) (float64, error) {
	if len(a) != len(b) || len(a) == 0 || k < 2 {
		return 0, errors.New("stats: weighted kappa needs two equal, non-empty rating lists and two or more categories")
	}
	n := float64(len(a))
	obs := make([][]float64, k)
	for i := range obs {
		obs[i] = make([]float64, k)
	}
	ra, rb := make([]float64, k), make([]float64, k)
	for i := range a {
		if a[i] < 0 || a[i] >= k || b[i] < 0 || b[i] >= k {
			return 0, errors.New("stats: a rating outside the categories")
		}
		obs[a[i]][b[i]]++
		ra[a[i]]++
		rb[b[i]]++
	}
	w := func(i, j int) float64 {
		d := math.Abs(float64(i - j))
		if linear {
			return d / float64(k-1)
		}
		return d * d / float64((k-1)*(k-1))
	}
	var do, de float64
	for i := 0; i < k; i++ {
		for j := 0; j < k; j++ {
			do += w(i, j) * obs[i][j] / n
			de += w(i, j) * (ra[i] / n) * (rb[j] / n)
		}
	}
	if de == 0 {
		return 1, nil // both raters used one and the same category throughout
	}
	return 1 - do/de, nil
}

// KendallTauB is Kendall's rank correlation with the tie correction, for two
// scorings of the same items.
func KendallTauB(x, y []float64) (float64, error) {
	if len(x) != len(y) || len(x) < 2 {
		return 0, errors.New("stats: tau-b needs two equal lists of two or more")
	}
	var conc, disc, tx, ty float64
	for i := 0; i < len(x); i++ {
		for j := i + 1; j < len(x); j++ {
			dx, dy := sign(x[i]-x[j]), sign(y[i]-y[j])
			switch {
			case dx == 0 && dy == 0:
			case dx == 0:
				tx++
			case dy == 0:
				ty++
			case dx == dy:
				conc++
			default:
				disc++
			}
		}
	}
	den := math.Sqrt((conc + disc + tx) * (conc + disc + ty))
	if den == 0 {
		return 0, errors.New("stats: tau-b undefined: one list is constant")
	}
	return (conc - disc) / den, nil
}

func sign(v float64) int {
	switch {
	case v > 0:
		return 1
	case v < 0:
		return -1
	}
	return 0
}

// Median of a list (the mean of the middle two for an even count).
func Median(xs []float64) float64 {
	if len(xs) == 0 {
		return math.NaN()
	}
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	m := len(s) / 2
	if len(s)%2 == 1 {
		return s[m]
	}
	return (s[m-1] + s[m]) / 2
}

// Rand is the bootstrap's source: a splitmix64 stream, so an interval can be
// reproduced from its seed on any machine.
type Rand struct{ s uint64 }

func NewRand(seed uint64) *Rand { return &Rand{seed} }

func (r *Rand) next() uint64 {
	r.s += 0x9E3779B97F4A7C15
	z := r.s
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
	z = (z ^ (z >> 27)) * 0x94D049BB133111EB
	return z ^ (z >> 31)
}

// Intn is uniform on 0..n-1 (n > 0), without modulo bias.
func (r *Rand) Intn(n int) int {
	lim := ^uint64(0) - ^uint64(0)%uint64(n)
	for {
		if v := r.next(); v < lim {
			return int(v % uint64(n))
		}
	}
}

// Bootstrap is the percentile interval (lo, hi at 2.5% and 97.5%) of stat
// over b resamples of n items with replacement. stat receives the indices
// drawn; a resample on which stat fails is skipped.
func Bootstrap(n, b int, seed uint64, stat func(idx []int) (float64, error)) (lo, hi float64, err error) {
	if n == 0 || b < 40 {
		return 0, 0, errors.New("stats: bootstrap needs items and at least 40 resamples")
	}
	r := NewRand(seed)
	idx := make([]int, n)
	var vals []float64
	for i := 0; i < b; i++ {
		for j := range idx {
			idx[j] = r.Intn(n)
		}
		if v, e := stat(idx); e == nil && !math.IsNaN(v) {
			vals = append(vals, v)
		}
	}
	if len(vals) < b/2 {
		return 0, 0, errors.New("stats: too many resamples failed")
	}
	sort.Float64s(vals)
	q := func(p float64) float64 { return vals[int(math.Floor(p*float64(len(vals)-1)+0.5))] }
	return q(0.025), q(0.975), nil
}
