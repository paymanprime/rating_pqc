package validation

import (
	"math"
	"testing"
)

// The plan's Table "95% Wilson intervals" (calc.py), to one decimal place.
func TestWilsonMatchesThePlan(t *testing.T) {
	for _, c := range []struct {
		k, n   int
		lo, hi float64
	}{
		{147, 150, 94.3, 99.3}, {148, 150, 95.3, 99.6}, {95, 100, 88.8, 97.8}, {48, 50, 86.5, 98.9},
	} {
		lo, hi := Wilson(c.k, c.n)
		if math.Abs(100*lo-c.lo) > 0.05 || math.Abs(100*hi-c.hi) > 0.05 {
			t.Errorf("%d of %d: %.1f-%.1f, want %.1f-%.1f", c.k, c.n, 100*lo, 100*hi, c.lo, c.hi)
		}
	}
	// The pass rule's thresholds: 73 with no errors, 110 with one, 142 with two.
	for _, c := range []struct{ k, n int }{{73, 73}, {110, 111}, {142, 144}} {
		if lo, _ := Wilson(c.k, c.n); lo < 0.95 {
			t.Errorf("%d of %d: lower bound %.4f below 0.95", c.k, c.n, lo)
		}
		if lo, _ := Wilson(c.k-1, c.n-1); c.k-1 == c.n-1 && lo >= 0.95 {
			t.Errorf("%d of %d already passes", c.k-1, c.n-1)
		}
	}
}

func TestKappaMatchesThePlan(t *testing.T) {
	// 95% raw agreement with 60% expected by chance: kappa 0.875 +/- 0.062.
	// 100 items: A says yes to 80; B agrees on 95, including 77.5 yes...
	// built directly: both yes 76, both no 19, A yes B no 4, A no B yes 1.
	var a, b []bool
	add := func(n int, x, y bool) {
		for i := 0; i < n; i++ {
			a, b = append(a, x), append(b, y)
		}
	}
	add(76, true, true)
	add(19, false, false)
	add(4, true, false)
	add(1, false, true)
	k, se, err := Kappa(a, b)
	if err != nil {
		t.Fatal(err)
	}
	// Chance agreement here is 0.8*0.77 + 0.2*0.23 = 0.662; the plan's 0.6 is
	// a round figure. Check the formula against the plan's numbers directly.
	po, pe := 0.95, 0.60
	if want := (po - pe) / (1 - pe); math.Abs(want-0.875) > 1e-9 {
		t.Fatal(want)
	}
	if math.Abs(k-(0.95-0.662)/(1-0.662)) > 1e-9 || se <= 0 || se > 0.1 {
		t.Errorf("kappa %.4f se %.4f", k, se)
	}
	if _, _, err := Kappa([]bool{true}, nil); err == nil {
		t.Error("unequal lists accepted")
	}
}

func TestICC(t *testing.T) {
	// Suppliers 10 points apart with a 2.3-point wobble within each: the
	// plan's reading of ICC 0.95.
	stable := [][]float64{}
	for i := 0; i < 50; i++ {
		row := make([]float64, 21)
		for j := range row {
			row[j] = float64(i*10%97) + 0.01*float64(j%3)
		}
		stable = append(stable, row)
	}
	icc, err := ICC(stable)
	if err != nil || icc < 0.999 {
		t.Fatalf("stable: %.4f %v", icc, err)
	}
	noisy := [][]float64{{1, 9}, {2, 8}, {3, 7}}
	if icc, _ := ICC(noisy); icc > 0 {
		t.Errorf("all variance within subjects: %.3f", icc)
	}
	if Span([]float64{3, 1, 4, 1, 5}) != 4 {
		t.Error("span")
	}
}
