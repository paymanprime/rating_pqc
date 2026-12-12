// Package grading is Stage 5's double grading (plan, "People: the evidence
// analyst and double grading"; O-2, X-11). The evidence analyst grades the
// queue; a keyed hash of each graded item picks 10% for a signer to grade
// again, blind, in V3's view; and every week the agreement between the two
// is reported as linear-weighted kappa on the three rubric levels and on the
// five grades separately (and on the joint scale, for continuity with V3),
// each with a bootstrap interval.
package grading

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"

	"github.com/paymanprime/rating_pqc/internal/stats"
)

// Rate is the share of the analyst's grades graded twice.
const Rate = 0.10

// Target is the agreement each scale must reach (V3's, restated).
const Target = 0.80

// MinPairs is the fewest pairs a week is judged on; fewer are pooled with
// the next week.
const MinPairs = 30

// Run is the continuing V3 run the sampled items join.
const Run = "double"

// SampleKey is the key the sample is picked with, derived from the
// application secret's token key for this use only (as appenv derives its
// keys).
func SampleKey(tokenKey []byte) []byte {
	m := hmac.New(sha256.New, tokenKey)
	m.Write([]byte("pqr/double-grading"))
	return m.Sum(nil)
}

// Selected decides, from a secret and the item's ID, whether it is in the
// double-graded sample. Graders cannot tell in advance which items will be
// checked, and the auditor who holds the secret can reproduce the choice.
func Selected(secret []byte, itemID string, rate float64) bool {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(itemID))
	u := binary.BigEndian.Uint64(m.Sum(nil)[:8])
	return float64(u>>11)/float64(1<<53) < rate
}

// Pair is one item graded by both: the first grader's rubric level and
// grade, and the second's.
type Pair struct {
	ID                string
	Rubric1, Rubric2  float64 // 0, 0.5 or 1
	Grade1, Grade2    int     // 0 to 4
	FirstBy, SecondBy string
}

func rubricIndex(r float64) int { return int(math.Round(r * 2)) }

// Agreement is the weekly review's measure.
type Agreement struct {
	Pairs                      int
	Rubric, RubricLo, RubricHi float64
	Grade, GradeLo, GradeHi    float64
	Joint                      float64
	FullLevelApart             []Pair // pairs a whole rubric level apart (0 against 1)
}

// Measure computes the agreement over pairs, with 95% bootstrap intervals
// (2,000 resamples, seeded so a week's figures reproduce).
func Measure(pairs []Pair, seed uint64) (*Agreement, error) {
	if len(pairs) < 2 {
		return nil, fmt.Errorf("grading: %d pairs", len(pairs))
	}
	n := len(pairs)
	ra, rb, ga, gb, ja, jb := make([]int, n), make([]int, n), make([]int, n), make([]int, n), make([]int, n), make([]int, n)
	a := &Agreement{Pairs: n}
	for i, p := range pairs {
		if p.Grade1 < 0 || p.Grade1 > 4 || p.Grade2 < 0 || p.Grade2 > 4 {
			return nil, fmt.Errorf("grading: pair %s has a grade outside E0 to E4", p.ID)
		}
		ra[i], rb[i], ga[i], gb[i] = rubricIndex(p.Rubric1), rubricIndex(p.Rubric2), p.Grade1, p.Grade2
		ja[i], jb[i] = ga[i]*3+ra[i], gb[i]*3+rb[i]
		if math.Abs(p.Rubric1-p.Rubric2) >= 1 {
			a.FullLevelApart = append(a.FullLevelApart, p)
		}
	}
	var err error
	if a.Rubric, err = kappa(ra, rb, 3); err != nil {
		return nil, err
	}
	if a.Grade, err = kappa(ga, gb, 5); err != nil {
		return nil, err
	}
	if a.Joint, err = kappa(ja, jb, 15); err != nil {
		return nil, err
	}
	interval := func(x, y []int, k int, s uint64) (float64, float64, error) {
		return stats.Bootstrap(n, 2000, s, func(idx []int) (float64, error) {
			xa, xb := make([]int, len(idx)), make([]int, len(idx))
			for i, j := range idx {
				xa[i], xb[i] = x[j], y[j]
			}
			return kappa(xa, xb, k)
		})
	}
	if a.RubricLo, a.RubricHi, err = interval(ra, rb, 3, seed); err != nil {
		return nil, err
	}
	if a.GradeLo, a.GradeHi, err = interval(ga, gb, 5, seed+1); err != nil {
		return nil, err
	}
	return a, nil
}

// kappa is linear-weighted kappa; two graders who agree on every item, all
// in one category, agree perfectly (the expected disagreement is zero).
func kappa(a, b []int, k int) (float64, error) {
	same := true
	for i := range a {
		same = same && a[i] == b[i]
	}
	if same && len(a) > 0 {
		return 1, nil
	}
	return stats.WeightedKappa(a, b, k, true)
}

// Weekly is one review: the measure, and the alert the rule raises ("" for
// none).
type Weekly struct {
	*Agreement
	Pairs int
	Alert string
}

// Review applies the rule (plan, "Alerts"): fewer than 30 pairs are pooled
// with the next week; below 0.80 on the rubric or on the grade, the signer
// re-grades the week's sample and the rubric note in question is revised;
// every pair a full rubric level apart becomes a worked example in the
// method paper.
func Review(pairs []Pair, seed uint64) (Weekly, error) {
	w := Weekly{Pairs: len(pairs)}
	if len(pairs) < MinPairs {
		w.Alert = fmt.Sprintf("%d pairs, fewer than %d: pooled with the next week", len(pairs), MinPairs)
		return w, nil
	}
	a, err := Measure(pairs, seed)
	if err != nil {
		return w, err
	}
	w.Agreement = a
	switch {
	case a.Rubric < Target || a.Grade < Target:
		w.Alert = fmt.Sprintf("agreement below %.2f (rubric %.3f, grade %.3f): the signer re-grades the week's sample and the rubric note in question is revised",
			Target, a.Rubric, a.Grade)
	case len(a.FullLevelApart) > 0:
		w.Alert = fmt.Sprintf("%d pairs a full rubric level apart: each becomes a worked example in the method paper", len(a.FullLevelApart))
	}
	return w, nil
}
