package sched

import (
	"fmt"
	"reflect"
	"testing"
	"time"
)

// TestPlanProperties: 2,000 TLS endpoints over 84 days.
func TestPlanProperties(t *testing.T) {
	start := time.Date(2027, 1, 18, 0, 0, 0, 0, time.UTC)
	const days, eps = 84, 2000
	total, maxDay := 0, 0
	for i := 0; i < eps; i++ {
		e := Endpoint{ID: fmt.Sprintf("ep-%04d.example:443", i), Kind: TLS}
		count := map[string][]int{} // probe/arg -> days seen
		for d := 0; d < days; d++ {
			day := start.AddDate(0, 0, d)
			js := Plan(e, day)
			if !reflect.DeepEqual(js, Plan(e, day)) {
				t.Fatal("plan not deterministic")
			}
			n := Conns(js)
			total += n
			if n > maxDay {
				maxDay = n
			}
			if n > DailyCap-ReprobeBudget {
				t.Fatalf("%s day %d: %d connections planned", e.ID, d, n)
			}
			regions := map[string]bool{}
			var times []time.Time
			for _, j := range js {
				if j.Probe == "P1a" {
					regions[j.Region] = true
				}
				count[j.Probe+"/"+j.Arg] = append(count[j.Probe+"/"+j.Arg], d)
				if j.At.Before(day) || !j.At.Before(day.Add(24*time.Hour)) {
					t.Fatalf("job outside its day: %v", j.At)
				}
				times = append(times, j.At)
			}
			if len(regions) != 3 {
				t.Fatalf("P1a not from all three regions on day %d", d)
			}
			for a := range times {
				for b := range times {
					if a != b && times[a].Sub(times[b]).Abs() < Spacing*time.Second {
						t.Fatalf("jobs %v and %v closer than %ds", times[a], times[b], Spacing)
					}
				}
			}
		}
		every := func(key string, period int) {
			ds := count[key]
			for w := 0; w+period <= days; w++ {
				c := 0
				for _, d := range ds {
					if d >= w && d < w+period {
						c++
					}
				}
				if c != 1 {
					t.Fatalf("%s %s: %d runs in days %d..%d, want exactly 1", e.ID, key, c, w, w+period-1)
				}
			}
		}
		every("P4/", 7)
		every("P6/drop,draft,tls12", 28)
		for _, g := range P2Groups {
			every("P2/"+g, 7)
		}
	}
	mean := float64(total) / float64(days*eps)
	t.Logf("TLS endpoint: mean %.2f connections a day, busiest day %d (cap %d, %d kept for re-probes)", mean, maxDay, DailyCap, ReprobeBudget)
	if mean < 7 || mean > 8 {
		t.Errorf("mean %.2f outside the expected 7..8", mean)
	}
}
