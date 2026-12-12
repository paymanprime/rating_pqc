package validation

import (
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/score"
)

// TestBacktest11: the Stage 5 back-test on the synthetic portfolio (X-03,
// X-04 on synthetic data). The real run uses the 30 April snapshot.
func TestBacktest11(t *testing.T) {
	b := 5000
	if raceEnabled || testing.Short() {
		b = 200
	}
	asOf := time.Date(2027, 4, 30, 0, 0, 0, 0, time.UTC)
	port := Portfolio11(300, 2027, asOf)
	r, err := Backtest(port, len(port), b)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("synthetic portfolio: %d suppliers, %d token-signing key sets, %d signed zones; bootstrap %d", r.Suppliers, r.TokenSets, r.Zones, r.B)
	for _, c := range r.Comparisons {
		t.Logf("%-45s tau %.3f  mean |d| %.2f  median %+.2f  5th..95th %+.2f..%+.2f  max %+.2f  |d|>1: %d  bands: %d of %d",
			c.Name, c.Tau, c.MeanAbs, c.Median, c.P5, c.P95, c.Max, c.Over1, c.BandChange, c.N)
	}
	t.Logf("zones: %d signed with a current algorithm, %d lowered under 1.1; every zone counted: %d lowered (worst %+.2f); %d disallowed, lowered on purpose",
		r.Zone.Signed, r.Zone.Lowered, r.Zone.NaiveLow, r.Zone.NaiveMin, r.Zone.Penalised)
	if !r.Pass() {
		t.Errorf("method 1.1 lets a zone signed with a current algorithm lower a score")
	}
	if r.Zone.NaiveLow == 0 {
		t.Error("the rejected alternative should lower some scores; the check is not checking")
	}
	if r.TokenSets < 150 || r.Zones < 70 {
		t.Errorf("portfolio has %d token sets and %d zones", r.TokenSets, r.Zones)
	}
	// X-04: the notice list is exactly the set whose band changes or whose
	// score moves by more than a point.
	c := r.Comparisons[1]
	if c.Name != "1.0 to 1.1" {
		t.Fatal(c.Name)
	}
	var want int
	m10, m11 := score.Method10(), score.Method11()
	m10.B, m11.B = b, b
	p, _ := score.LookupProfile(score.DefaultProfile)
	listed := map[string]bool{}
	for _, n := range r.Notices {
		listed[n.Supplier] = true
	}
	for _, x := range port {
		a, _ := score.Score(x.Snapshot, p, m10)
		bb, _ := score.Score(x.Snapshot, p, m11)
		moves := a.Band != bb.Band || bb.Score-a.Score > 1 || a.Score-bb.Score > 1
		if moves {
			want++
		}
		if moves != listed[x.Supplier] {
			t.Errorf("%s: moves %v, listed %v", x.Supplier, moves, listed[x.Supplier])
		}
	}
	if len(r.Notices) != want {
		t.Errorf("%d notices, want %d", len(r.Notices), want)
	}
	if md := r.Markdown(); len(md) < 500 {
		t.Errorf("report:\n%s", md)
	}
}
