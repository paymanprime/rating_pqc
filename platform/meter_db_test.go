package platform

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"
)

// fakeMeter is Stripe's meter as documented: an identifier seen in the
// last 24 hours is refused; totals are summed by the event's timestamp.
type fakeMeter struct {
	mu     sync.Mutex
	seen   map[string]time.Time
	events []MeterEvent
	now    func() time.Time
	fail   bool // the next Send succeeds at the meter but reports an error (a crash before marking)
}

func (m *fakeMeter) Send(_ context.Context, e MeterEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if at, ok := m.seen[e.Identifier]; ok && m.now().Sub(at) < 24*time.Hour {
		return ErrDuplicate
	}
	m.seen[e.Identifier] = m.now()
	m.events = append(m.events, e)
	if m.fail {
		m.fail = false
		return fmt.Errorf("connection reset after the meter accepted it")
	}
	return nil
}

func (m *fakeMeter) Total(_ context.Context, customer string, from, to time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, e := range m.events {
		if e.Customer == customer && !e.Timestamp.Before(from) && e.Timestamp.Before(to) {
			n += e.Value
		}
	}
	return n, nil
}

// TestMetering (D-2, X-05): four callers make 2,100 metered requests, 100
// of them retries of earlier IDs, while batches are cut every 50 ms; each
// request is counted once and every row is in exactly one batch. A batch
// whose send crashed after the meter took it is sent again and refused as
// a duplicate; the month's totals then equal the meter's.
func TestMetering(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	P1, P2 := w.platforms[0], w.platforms[1]
	now := time.Now()
	meter := &fakeMeter{seen: map[string]time.Time{}, now: func() time.Time { return now }}
	j := &Jobs{DB: w.app, Sink: meter, Now: func() time.Time { return now }}

	stop := make(chan struct{})
	var cuts sync.WaitGroup
	cuts.Add(1)
	batches := 0
	go func() {
		defer cuts.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				bs, err := j.Cut(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				batches += len(bs)
			}
		}
	}()
	var calls sync.WaitGroup
	var mu sync.Mutex
	counted, records := 0, int64(0)
	for c := 0; c < 4; c++ {
		calls.Add(1)
		go func(c int) {
			defer calls.Done()
			r := rand.New(rand.NewPCG(uint64(c), 7))
			p := []string{P1, P2}[c%2]
			for i := 0; i < 525; i++ {
				id := fmt.Sprintf("req-%d-%d", c, i)
				if i%21 == 20 {
					k := r.IntN(i)
					if k%21 == 20 {
						k-- // a retry of a request, not of a retry
					}
					id = fmt.Sprintf("req-%d-%d", c, k)
				}
				n := r.IntN(1000)
				var fresh bool
				err := Tx(ctx, w.app, p, func(tx *sql.Tx) error {
					var err error
					fresh, err = Meter(ctx, tx, id, "listEvidence", n)
					return err
				})
				if err != nil {
					t.Error(err)
					return
				}
				if fresh {
					mu.Lock()
					counted++
					records += int64(n)
					mu.Unlock()
				}
			}
		}(c)
	}
	calls.Wait()
	close(stop)
	cuts.Wait()
	last, err := j.Cut(ctx)
	if err != nil {
		t.Fatal(err)
	}
	batches += len(last)
	var rows, unbatched int
	var sumRows, sumBatches int64
	if err := w.su.QueryRow(`SELECT count(*), count(*) FILTER (WHERE batch_id IS NULL), coalesce(sum(records), 0) FROM pqr.platform_usage`).Scan(&rows, &unbatched, &sumRows); err != nil {
		t.Fatal(err)
	}
	if err := w.su.QueryRow(`SELECT coalesce(sum(records), 0) FROM pqr.platform_usage_batch`).Scan(&sumBatches); err != nil {
		t.Fatal(err)
	}
	var mismatched int
	if err := w.su.QueryRow(`SELECT count(*) FROM pqr.platform_usage_batch b WHERE b.records <> (SELECT coalesce(sum(u.records), 0) FROM pqr.platform_usage u WHERE u.batch_id = b.id)
		OR b.requests <> (SELECT count(*) FROM pqr.platform_usage u WHERE u.batch_id = b.id)`).Scan(&mismatched); err != nil {
		t.Fatal(err)
	}
	t.Logf("2,100 calls: %d counted, %d records, in %d batches", rows, sumRows, batches)
	if rows != 2000 || counted != 2000 || unbatched != 0 || sumRows != records || sumBatches != sumRows || mismatched != 0 {
		t.Fatalf("rows %d counted %d unbatched %d; records %d/%d/%d; batches that do not add up %d", rows, counted, unbatched, sumRows, records, sumBatches, mismatched)
	}

	// Send: the first batch's send "crashes" after the meter took it.
	meter.fail = true
	rep, err := j.Send(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Failed != 1 || rep.Sent != batches-1 {
		t.Fatalf("first send: %+v of %d batches", rep, batches)
	}
	now = now.Add(time.Hour)
	rep, err = j.Send(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Duplicates != 1 || rep.Sent != 0 || rep.Failed != 0 {
		t.Fatalf("the resend: %+v", rep)
	}
	var meterTotal int64
	for _, e := range meter.events {
		meterTotal += e.Value
	}
	if meterTotal != sumRows {
		t.Errorf("the meter holds %d, we counted %d", meterTotal, sumRows)
	}
	ls, err := j.Reconcile(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ls {
		t.Logf("%s: ours %d, the meter's %d, %d batches", l.Name, l.Ours, l.Meter, l.Batches)
		if !l.Equal {
			t.Errorf("%s does not reconcile: %+v", l.Name, l)
		}
	}
	// A resend more than 24 hours later is counted twice by the meter; the
	// reconciliation finds it.
	now = now.Add(25 * time.Hour)
	if _, err := w.su.Exec(`UPDATE pqr.platform_usage_batch SET sent_at = NULL WHERE id = (SELECT id FROM pqr.platform_usage_batch WHERE records > 0 ORDER BY cut_at LIMIT 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Send(ctx); err != nil {
		t.Fatal(err)
	}
	ls, err = j.Reconcile(ctx, now.Add(-25*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	differs := false
	for _, l := range ls {
		differs = differs || !l.Equal
	}
	if !differs {
		t.Error("a late resend went unnoticed")
	}
	// The sender as the platform role: refused.
	err = Tx(ctx, w.app, P1, func(tx *sql.Tx) error {
		_, err := tx.Exec(`SELECT * FROM pqr.platform_usage_unsent()`)
		return err
	})
	if err == nil {
		t.Error("the platform role listed unsent batches")
	}
}
