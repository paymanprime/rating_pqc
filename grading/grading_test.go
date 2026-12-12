package grading

import (
	"fmt"
	"math"
	"math/rand/v2"
	"strings"
	"testing"
)

// TestSelected is X-11's sample rate: 9 to 11% of 20,000 items, reproducible
// with the secret, independent of another secret's choice.
func TestSelected(t *testing.T) {
	s1, s2 := []byte("secret-one"), []byte("secret-two")
	n, both := 0, 0
	for i := 0; i < 20000; i++ {
		id := fmt.Sprintf("ev-%06d", i)
		a, b := Selected(s1, id, Rate), Selected(s2, id, Rate)
		if a {
			n++
		}
		if a && b {
			both++
		}
		if a != Selected(s1, id, Rate) {
			t.Fatal("not reproducible")
		}
	}
	rate := float64(n) / 20000
	if rate < 0.09 || rate > 0.11 || math.Abs(rate-0.10) > 0.007 {
		t.Errorf("rate %.4f", rate)
	}
	t.Logf("10%% sample: %.2f%% selected of 20,000; overlap between two secrets %.2f%% (independent: 1%%)", 100*rate, 100*float64(both)/20000)
}

// simulate makes n pairs on k categories where the second grader is one
// category off a share of the time.
func simulate(rg *rand.Rand, n, k int, off float64) ([]int, []int) {
	var x, y []int
	for i := 0; i < n; i++ {
		v := rg.IntN(k)
		w := v
		if rg.Float64() < off {
			if v == k-1 || (v > 0 && rg.IntN(2) == 0) {
				w = v - 1
			} else {
				w = v + 1
			}
		}
		x, y = append(x, v), append(y, w)
	}
	return x, y
}

// TestKappaDependsOnScale: the same habit, one category off 15% of the time,
// on the three scales (plan, Table "The same habit ... on three scales").
func TestKappaDependsOnScale(t *testing.T) {
	rg := rand.New(rand.NewPCG(4, 4))
	got := map[int]float64{}
	for _, k := range []int{15, 5, 3} {
		x, y := simulate(rg, 2000, k, 0.15)
		got[k], _ = kappa(x, y, k)
		t.Logf("%2d categories, one off 15%% of the time: linear-weighted kappa %.3f", k, got[k])
	}
	if !(got[15] > got[5] && got[5] > got[3]) || got[15] < 0.95 || got[3] > 0.86 {
		t.Errorf("kappa by scale %v", got)
	}
	if k, _ := kappa([]int{2, 2, 2}, []int{2, 2, 2}, 3); k != 1 {
		t.Errorf("identical single-category graders: %v", k)
	}
}

func pairs(rubric1, rubric2 []int, grade1, grade2 []int) []Pair {
	var ps []Pair
	for i := range rubric1 {
		ps = append(ps, Pair{ID: fmt.Sprint(i), Rubric1: float64(rubric1[i]) / 2, Rubric2: float64(rubric2[i]) / 2, Grade1: grade1[i], Grade2: grade2[i]})
	}
	return ps
}

// TestReview: the weekly rule. A lax grader, one rubric level off 20% of the
// time, passes the joint scale but not the rubric; a good one passes both;
// fewer than 30 pairs are pooled; a pair a full level apart is flagged.
func TestReview(t *testing.T) {
	rg := rand.New(rand.NewPCG(7, 7))
	r1, r2 := simulate(rg, 200, 3, 0.20)
	g1, g2 := simulate(rg, 200, 3, 0.02)
	w, err := Review(pairs(r1, r2, g1, g2), 1)
	if err != nil {
		t.Fatal(err)
	}
	if w.Joint < Target || w.Rubric >= Target || !strings.Contains(w.Alert, "re-grades") {
		t.Errorf("lax grader: joint %.3f rubric %.3f grade %.3f; %q", w.Joint, w.Rubric, w.Grade, w.Alert)
	}
	t.Logf("lax grader, 200 pairs: joint %.3f, rubric %.3f [%.3f, %.3f], grade %.3f [%.3f, %.3f]: %s",
		w.Joint, w.Rubric, w.RubricLo, w.RubricHi, w.Grade, w.GradeLo, w.GradeHi, w.Alert)
	r1, r2 = simulate(rg, 200, 3, 0.03)
	for i := range r2 { // no pair a full level apart
		if r1[i]-r2[i] == 2 || r2[i]-r1[i] == 2 {
			r2[i] = r1[i]
		}
	}
	w, _ = Review(pairs(r1, r2, g1, g2), 1)
	if w.Alert != "" || w.Rubric < Target || w.Grade < Target || w.RubricLo > w.Rubric || w.RubricHi < w.Rubric {
		t.Errorf("good grader: %+v %q", w.Agreement, w.Alert)
	}
	r1[0], r2[0] = 0, 2 // one pair a full level apart
	w, _ = Review(pairs(r1, r2, g1, g2), 1)
	if !strings.Contains(w.Alert, "full rubric level") || len(w.FullLevelApart) != 1 {
		t.Errorf("full level apart: %q", w.Alert)
	}
	w, _ = Review(pairs(r1[:29], r2[:29], g1[:29], g2[:29]), 1)
	if !strings.Contains(w.Alert, "pooled") || w.Agreement != nil {
		t.Errorf("29 pairs: %q", w.Alert)
	}
	if _, err := Measure(pairs([]int{0}, []int{0}, []int{5}, []int{0}), 1); err == nil {
		t.Error("a pair outside the scale was measured")
	}
}
