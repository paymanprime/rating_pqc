package monitor

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand/v2"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/store/storetest"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// TestBucketRace is acceptance test U-06: sixteen workers race for six
// seconds over 160 virtual hosts. Forty share one address, so the address
// limit binds; the other 120, on two addresses, share one CDN address, so the
// CDN limit binds. In every window that starts at a grant, timed by the
// database clock, no bucket may grant more than its burst plus its rate
// times the window.
func TestBucketRace(t *testing.T) {
	if testing.Short() {
		t.Skip("six seconds")
	}
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	app.SetMaxOpenConns(20)
	limits := map[string]Bucket{"addr:198.51.100.7": {"addr:198.51.100.7", 10, 10}, "cdn:203.0.113.9": {"cdn:203.0.113.9", 50, 50}}
	var jobs [][]string
	for i := 0; i < 40; i++ {
		k := fmt.Sprintf("vhost:a%d", i)
		limits[k] = Bucket{k, 1, 1}
		jobs = append(jobs, []string{k, "addr:198.51.100.7"})
	}
	for i := 0; i < 120; i++ {
		k, a := fmt.Sprintf("vhost:c%d", i), fmt.Sprintf("addr:c%d", i%2)
		limits[k], limits[a] = Bucket{k, 1, 1}, Bucket{a, 1000, 1000}
		jobs = append(jobs, []string{k, a, "cdn:203.0.113.9"})
	}
	type grant struct {
		at   time.Time
		keys []string
	}
	var mu sync.Mutex
	var grants []grant
	stop := time.Now().Add(6 * time.Second)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func(seed uint64) {
			defer wg.Done()
			r := rand.New(rand.NewPCG(seed, 1))
			for time.Now().Before(stop) {
				keys := jobs[r.IntN(len(jobs))]
				bs := make([]Bucket, len(keys))
				for i, k := range keys {
					bs[i] = limits[k]
				}
				var wait time.Duration
				var at time.Time
				err := tenancy.Tx(context.Background(), app, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
					var err error
					wait, at, err = Take(context.Background(), tx, bs)
					return err
				})
				if err != nil {
					errs <- err
					return
				}
				if wait == 0 {
					mu.Lock()
					grants = append(grants, grant{at, keys})
					mu.Unlock()
				} else {
					time.Sleep(min(wait, 50*time.Millisecond))
				}
			}
		}(uint64(w))
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	for _, k := range []string{"addr:198.51.100.7", "cdn:203.0.113.9", "vhost:a0", "vhost:c0"} {
		b := limits[k]
		var ts []time.Time
		for _, g := range grants {
			for _, gk := range g.keys {
				if gk == k {
					ts = append(ts, g.at)
				}
			}
		}
		sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
		worst := 0.0
		for i := range ts {
			for j := i; j < len(ts); j++ {
				w := ts[j].Sub(ts[i]).Seconds()
				if over := float64(j-i+1) - (b.Burst + b.Rate*w); over > worst {
					worst = over
				}
			}
		}
		t.Logf("%-20s grants %3d in 6 s; worst excess over burst+rate*window %+.3f", k, len(ts), worst)
		if worst > 1e-6 {
			t.Errorf("%s exceeded its limit by %.3f", k, worst)
		}
	}
	if len(grants) < 300 {
		t.Errorf("only %d grants: the buckets throttle more than they should", len(grants))
	}
	// Only the service principal may take tokens.
	err := tenancy.Tx(context.Background(), app, tenancy.ForTenant("aaaaaaaa-0000-4000-8000-000000000001"), func(tx *sql.Tx) error {
		_, _, err := Take(context.Background(), tx, []Bucket{Addr("192.0.2.1")})
		return err
	})
	if err == nil {
		t.Fatal("a tenant's worker took a token")
	}
}
