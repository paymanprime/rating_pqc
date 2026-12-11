package ratelimit

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestSpacing is T-05 at a tenth of the real spacings: many names behind one
// address, three probes each, all requested at once by concurrent workers.
// No virtual host and no address may start connections closer together than
// its spacing, and in-flight work never exceeds the ceiling.
func TestSpacing(t *testing.T) {
	lim := Limits{PerVHost: 100 * time.Millisecond, PerAddr: 10 * time.Millisecond, PerCDNAddr: 2 * time.Millisecond, InFlight: 8}
	for _, cdn := range []bool{false, true} {
		l := New(lim)
		var mu sync.Mutex
		var grants []Grant
		l.OnGrant = func(g Grant) { mu.Lock(); grants = append(grants, g); mu.Unlock() }
		addr := netip.MustParseAddrPort("198.51.100.20:443")
		var inFlight, peakInFlight atomic.Int32
		var wg sync.WaitGroup
		for probe := 0; probe < 3; probe++ {
			for n := 0; n < 40; n++ {
				wg.Add(1)
				go func(sni string) {
					defer wg.Done()
					rel, err := l.Acquire(context.Background(), addr, sni, cdn)
					if err != nil {
						t.Error(err)
						return
					}
					if v := inFlight.Add(1); v > peakInFlight.Load() {
						peakInFlight.Store(v)
					}
					time.Sleep(3 * time.Millisecond) // a handshake
					inFlight.Add(-1)
					rel()
				}(fmt.Sprintf("name%d.example", n))
			}
		}
		wg.Wait()
		if len(grants) != 120 {
			t.Fatalf("%d grants", len(grants))
		}
		spacing := lim.PerAddr
		if cdn {
			spacing = lim.PerCDNAddr
		}
		byVHost := map[string][]time.Time{}
		var all []time.Time
		for _, g := range grants {
			byVHost[g.SNI] = append(byVHost[g.SNI], g.At)
			all = append(all, g.At)
		}
		if gap := minGap(all); gap < spacing {
			t.Errorf("cdn=%v: address gap %v < %v", cdn, gap, spacing)
		}
		for sni, ts := range byVHost {
			if gap := minGap(ts); gap < lim.PerVHost {
				t.Errorf("cdn=%v: %s gap %v < %v", cdn, sni, gap, lim.PerVHost)
			}
		}
		if peakInFlight.Load() > int32(lim.InFlight) {
			t.Errorf("in flight %d > %d", peakInFlight.Load(), lim.InFlight)
		}
	}
}

func minGap(ts []time.Time) time.Duration {
	sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
	gap := time.Hour
	for i := 1; i < len(ts); i++ {
		if d := ts[i].Sub(ts[i-1]); d < gap {
			gap = d
		}
	}
	return gap
}

func TestCancel(t *testing.T) {
	l := New(Limits{PerVHost: time.Hour, PerAddr: time.Hour, InFlight: 1})
	a := netip.MustParseAddrPort("198.51.100.1:443")
	rel, err := l.Acquire(context.Background(), a, "x", false)
	if err != nil {
		t.Fatal(err)
	}
	rel()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := l.Acquire(ctx, a, "x", false); err == nil {
		t.Fatal("second acquire within the spacing succeeded")
	}
	// The permit was returned on cancellation.
	if _, err := l.Acquire(context.Background(), netip.MustParseAddrPort("198.51.100.2:443"), "y", false); err != nil {
		t.Fatal(err)
	}
}

func TestPeaks(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	a := netip.MustParseAddrPort("198.51.100.3:443")
	var gs []Grant
	for i := 0; i < 25; i++ { // 10 a second for 2.5 seconds, 5 names
		gs = append(gs, Grant{At: t0.Add(time.Duration(i) * 100 * time.Millisecond), Addr: a, SNI: fmt.Sprintf("n%d", i%5)})
	}
	p := Peaks(gs)
	if p.Addr != 10 || p.VHost != 2 || p.Grants != 25 {
		t.Fatalf("%+v", p)
	}
}
