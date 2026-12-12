package evidence

import "testing"

// TestBank: the 31 joint questions and two asked added items, the tiers'
// counts (5 for tier 4, 12 for tiers 2 and 3, all for tier 1, after the
// firmware questions a software service is not asked), and the dimensions
// of the 5 December plan's Table "Items by dimension".
func TestBank(t *testing.T) {
	b := Default()
	if len(b.Items) != 33 || len(b.Observed) != 1 || b.Observed[0].Dim != 4 || b.Observed[0].Importance != 2 {
		t.Fatalf("%d items, %d observed", len(b.Items), len(b.Observed))
	}
	dims := map[int]int{}
	for _, q := range b.Items {
		dims[q.Dim]++
	}
	if dims[3] != 5 || dims[4] != 8 || dims[5] != 15 || dims[6] != 5 {
		t.Fatalf("items by dimension %v, want D3 5, D4 8, D5 15, D6 3 joint plus 2 added", dims)
	}
	for tier, want := range map[int]int{4: 5, 3: 12, 2: 12, 1: 30} {
		if got := len(b.Asked(tier, "software")); got != want {
			t.Errorf("tier %d, software: %d items, want %d", tier, got, want)
		}
	}
	if got := len(b.Asked(1, "hardware")); got != 33 {
		t.Errorf("tier 1, hardware: %d items, want 33", got)
	}
	if ok, why := b.AskedFor("L7", 1, "software"); ok || why == "" {
		t.Error("a firmware question was asked of a software service")
	}
	if ok, _ := b.AskedFor("C6", 4, "software"); ok {
		t.Error("tier 4 was asked a full-set item")
	}
	if _, err := LoadBank([]byte(`{"version":"x","tiers":{},"items":[],"observed":[],"extra":1}`)); err == nil {
		t.Error("unknown field accepted")
	}
}
