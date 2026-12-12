package validation

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/score"
)

func profileFor(t *testing.T) *score.Profile {
	p, err := score.LookupProfile(score.DefaultProfile)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// V5's pre-run, reproduced: 300 synthetic suppliers, 1,000 perturbations;
// the plan reports a median of 0.941, a 5th percentile of 0.910 and a
// minimum of 0.883 on the Stage 3 engine.
func TestV5PreRun(t *testing.T) {
	if testing.Short() {
		t.Skip("V5 re-scores 300 suppliers a thousand times")
	}
	asOf := time.Date(2027, 2, 22, 0, 0, 0, 0, time.UTC)
	snaps := Synthetic(300, 5, asOf)
	runs := 1000
	if raceEnabled {
		runs = 60
	}
	r, err := RunV5(snaps, len(snaps), profileFor(t), score.Method10(), runs, 2027)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("V5: median %.3f, 5th percentile %.3f, minimum %.3f", r.Median, r.P5, r.Min)
	if !r.Pass || r.Median < 0.9 || r.Min < 0.8 {
		t.Errorf("median %.3f, minimum %.3f", r.Median, r.Min)
	}
	again, _ := RunV5(Synthetic(300, 5, asOf), 300, profileFor(t), score.Method10(), runs, 2027)
	if again.Median != r.Median || again.Min != r.Min {
		t.Error("the run does not reproduce from its seeds")
	}
	if md := r.Markdown(); !strings.Contains(md, "300 of them synthetic") || !strings.Contains(md, "meets the target") {
		t.Errorf("%s", md)
	}
}

// V7's restated criteria hold on the worked example under method 1.0.
func TestV7(t *testing.T) {
	b, err := os.ReadFile("../../../score/testdata/worked.json")
	if err != nil {
		t.Fatal(err)
	}
	var s score.Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	r, err := RunV7(s, profileFor(t), score.Method10())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("\n%s", r.Markdown())
	if !r.Pass {
		t.Error("a V7 criterion fails")
	}
	byName := map[string]Tactic{}
	for _, x := range r.Tactics {
		byName[x.Name[:2]+x.Kind] = x
	}
	// The role-weight rule cuts tactic 2 well below its unconfirmed worst case.
	disc, conf := byName["2 observation"], byName["2 reference"]
	if disc.Gain >= conf.Gain || disc.Gain > V7Limit {
		t.Errorf("tactic 2: discovered %+.2f, confirmed %+.2f", disc.Gain, conf.Gain)
	}
	if u := byName["4bunverifiable"]; u.Gain <= 0 || u.Observed != 0 || u.Attested <= 0 {
		t.Errorf("4b: %+v", u)
	}
	if f := byName["4afalse-claim"]; !f.Contradicts {
		t.Errorf("4a raised no contradiction: %+v", f)
	}
}
