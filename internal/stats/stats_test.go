package stats

import (
	"math"
	"testing"
)

func near(t *testing.T, what string, got, want, tol float64) {
	t.Helper()
	if math.Abs(got-want) > tol {
		t.Errorf("%s = %.6f, want %.6f", what, got, want)
	}
}

// Values checked against a hand computation and the published example of
// Cohen (1968) style tables: perfect agreement is 1, independence about 0.
func TestWeightedKappa(t *testing.T) {
	a := []int{0, 1, 2, 2, 1, 0, 2, 1}
	k, _ := WeightedKappa(a, a, 3, false)
	near(t, "identical", k, 1, 1e-12)
	// One disagreement by one step in eight, quadratic weights:
	// do = (1/4)/8; de from margins (a: 2,3,3; b: 2,2,4).
	b := []int{0, 1, 2, 2, 2, 0, 2, 1}
	k, _ = WeightedKappa(a, b, 3, false)
	var de float64
	ra, rb := []float64{2, 3, 3}, []float64{2, 2, 4}
	for i := 0; i < 3; i++ {
		for j := 0; j < 3; j++ {
			de += float64((i-j)*(i-j)) / 4 * ra[i] / 8 * rb[j] / 8
		}
	}
	near(t, "one step off", k, 1-(0.25/8)/de, 1e-12)
	// Opposite extremes give a negative kappa.
	k, _ = WeightedKappa([]int{0, 0, 2, 2}, []int{2, 2, 0, 0}, 3, false)
	if k >= 0 {
		t.Errorf("reversed: %v", k)
	}
	if _, err := WeightedKappa([]int{0}, []int{3}, 3, false); err == nil {
		t.Error("an out-of-range rating was accepted")
	}
}

func TestKendallTauB(t *testing.T) {
	tau, _ := KendallTauB([]float64{1, 2, 3, 4, 5}, []float64{1, 2, 3, 4, 5})
	near(t, "same order", tau, 1, 1e-12)
	tau, _ = KendallTauB([]float64{1, 2, 3, 4, 5}, []float64{5, 4, 3, 2, 1})
	near(t, "reversed", tau, -1, 1e-12)
	// With ties: x = 1,2,2,3; y = 1,3,2,4. Pairs: concordant 5, discordant 0,
	// tied in x only 1: tau-b = 5 / sqrt((5+0+1)(5+0+0)).
	tau, _ = KendallTauB([]float64{1, 2, 2, 3}, []float64{1, 3, 2, 4})
	near(t, "ties", tau, 5/math.Sqrt(30), 1e-12)
	if _, err := KendallTauB([]float64{1, 1}, []float64{1, 2}); err == nil {
		t.Error("a constant list was accepted")
	}
}

func TestBootstrap(t *testing.T) {
	xs := []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	mean := func(idx []int) (float64, error) {
		s := 0.0
		for _, i := range idx {
			s += xs[i]
		}
		return s / float64(len(idx)), nil
	}
	lo, hi, err := Bootstrap(len(xs), 2000, 7, mean)
	if err != nil || lo > 5.5 || hi < 5.5 || lo < 3 || hi > 8 {
		t.Errorf("[%v, %v] %v", lo, hi, err)
	}
	lo2, hi2, _ := Bootstrap(len(xs), 2000, 7, mean)
	if lo != lo2 || hi != hi2 {
		t.Error("the same seed gave another interval")
	}
	if Median([]float64{3, 1, 2, 4}) != 2.5 || Median([]float64{3, 1, 2}) != 2 {
		t.Error("median")
	}
}
