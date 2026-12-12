package panel

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/probe/probemsg"
)

// base is a 500-endpoint run where every field has a steady value.
func base(fields []string) Run {
	r := Run{}
	for i := 0; i < 500; i++ {
		m := map[string]string{}
		for _, f := range fields {
			m[f] = "v"
		}
		r[fmt.Sprintf("h%03d.example", i)] = m
	}
	return r
}

func clone(r Run) Run {
	out := Run{}
	for h, m := range r {
		c := map[string]string{}
		for k, v := range m {
			c[k] = v
		}
		out[h] = c
	}
	return out
}

// churn changes n distinct observations, each a different transition.
func churn(r Run, n, offset int) Run {
	out := clone(r)
	for i := 0; i < n; i++ {
		h := fmt.Sprintf("h%03d.example", (offset+i*7)%500)
		f := Fields[i%len(Fields)]
		out[h][f] = fmt.Sprintf("x%d", offset+i)
	}
	return out
}

func TestRule1(t *testing.T) {
	a := base(Fields)
	aa2 := churn(a, 5, 0)
	if Threshold(3000) != 15 || Threshold(1500) != 7 {
		t.Fatalf("thresholds %d %d", Threshold(3000), Threshold(1500))
	}
	pass := Decide(a, aa2, a, churn(a, 20, 100), Fields, nil) // 20 - 5 = 15: not more than 15
	if pass.Rule1Blocked || pass.Blocked || pass.DAB != 20 || pass.DAA != 5 || pass.Observations != 3000 {
		t.Errorf("15 over: %+v", pass)
	}
	if !pass.Borderline {
		t.Error("exactly at the threshold must be borderline")
	}
	block := Decide(a, aa2, a, churn(a, 21, 100), Fields, nil)
	if !block.Rule1Blocked || !block.Blocked {
		t.Error("16 over the A/A churn must block")
	}
	clear := Decide(a, aa2, a, churn(a, 8, 100), Fields, nil)
	if clear.Blocked || clear.Borderline {
		t.Errorf("3 over: %+v", clear)
	}
}

func TestRule2(t *testing.T) {
	a := base(Fields)
	b := clone(a)
	for _, h := range []string{"h001.example", "h002.example", "h003.example"} {
		b[h][FieldP4] = "inconclusive" // one parser change, three servers, the same wrong answer
	}
	d := Decide(a, a, a, b, Fields, nil)
	if !d.Rule2Blocked || !d.Blocked || len(d.Repeats) != 1 || len(d.Repeats[0].Hosts) != 3 {
		t.Fatalf("systematic transition: %+v", d)
	}
	tr := Transition{FieldP4, "v", "inconclusive"}
	if d := Decide(a, a, a, b, Fields, map[Transition]string{tr: "CDN rollout, change log 2027-01-06"}); d.Blocked {
		t.Error("an explained transition must not block")
	}
	aa2 := clone(a)
	aa2["h400.example"][FieldP4] = "inconclusive"
	if d := Decide(a, aa2, a, b, Fields, nil); d.Rule2Blocked || !d.Repeats[0].InAA {
		t.Error("a transition seen in A/A is churn, not the candidate")
	}
	two := clone(a)
	two["h001.example"][FieldDrop] = "split"
	two["h002.example"][FieldDrop] = "split"
	if d := Decide(a, a, a, two, Fields, nil); d.Blocked || !d.Borderline {
		t.Errorf("two endpoints: %+v", d)
	}
}

func TestFirstUse(t *testing.T) {
	r0 := base(SharedFields) // R0 has no P4, drop or draft
	r0aa := churn(r0, 3, 0)
	c1 := base(Fields)
	c2 := clone(c1)
	f := DecideFirstUse(r0, r0aa, r0, c1, c2, nil)
	if f.Blocked || f.Shared.Observations != 1500 || f.Shared.Threshold != 7 || f.NewObservations != 1500 {
		t.Fatalf("clean first use: %+v", f)
	}
	// R0's A/A rate is 3/1,500 = 0.2%; the candidate may differ from itself on
	// the new fields by up to 0.7%: 10 of 1,500.
	for i := 0; i < 11; i++ {
		c2[fmt.Sprintf("h%03d.example", i*13)][NewFields[i%3]] = fmt.Sprintf("y%d", i)
	}
	f = DecideFirstUse(r0, r0aa, r0, c1, c2, nil)
	if !f.NewRule1Blocked || !f.Blocked {
		t.Errorf("11 of 1,500 against an allowance of 10.5: %+v", f)
	}
}

func TestRecord(t *testing.T) {
	a := base(Fields)
	b := churn(a, 2, 0)
	rec := Decide(a, a, a, b, Fields, nil).Record("Panel A/B, prober-2.0.0 against prober-1.0.0")
	for _, want := range []string{"The panel passes", "| h000.example |", "Rule 1: d_AB 2 - d_AA 0 = 2 against a threshold of 15: passes"} {
		if !strings.Contains(rec, want) {
			t.Errorf("record lacks %q:\n%s", want, rec)
		}
	}
}

func TestRunID(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		id := NewRunID()
		if !ValidRunID(id) || seen[id] {
			t.Fatalf("NewRunID() = %q", id)
		}
		if _, err := uuid(id); err != nil {
			t.Fatal(err)
		}
		seen[id] = true
	}
	for _, bad := range []string{"", "01234567-0000-4000-8000-000000000000", "00000000-0000-4000-8000-00000000000", "00000000-0000-4000-8000-00000000000G"} {
		if ValidRunID(bad) {
			t.Errorf("ValidRunID(%q)", bad)
		}
	}
	// A V1 baseline's key under such an ID still parses for ingest, which then
	// finds no group and ignores it.
	key := probemsg.ResultKey("us-east-1", NewRunID(), GroupBase+3, 1)
	if _, _, g, _, err := probemsg.ParseResultKey(key); err != nil || g != GroupBase+3 {
		t.Fatalf("ParseResultKey(%q) = %d, %v", key, g, err)
	}
}

func uuid(s string) ([16]byte, error) {
	var out [16]byte
	h := strings.ReplaceAll(s, "-", "")
	if len(h) != 32 {
		return out, fmt.Errorf("%q is not a UUID", s)
	}
	_, err := hex.Decode(out[:], []byte(h))
	return out, err
}

func TestRequested(t *testing.T) {
	// As excludeRequested builds it: each requested line's name and its
	// registrable domain.
	ex := map[string]bool{"www.bank.example.co.uk": true, "example.co.uk": true, "shop.example": true}
	for h, want := range map[string]bool{
		"WWW.Bank.Example.co.uk.": true, "example.co.uk": true, "api.example.co.uk": true,
		"shop.example": true, "api.shop.example": true, "other.example": false, "example.org.uk": false,
	} {
		if got := Requested(h, ex); got != want {
			t.Errorf("Requested(%q) = %v", h, got)
		}
	}
}
