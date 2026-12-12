package jobq

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/store"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

func setup(t *testing.T) *sql.DB {
	db := storetest.New(t)
	if _, err := db.Exec(`CREATE TABLE effect (key text, n int)`); err != nil {
		t.Fatal(err)
	}
	return db
}

func count(t *testing.T, db *sql.DB, q string, args ...any) int {
	var n int
	if err := db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func state(t *testing.T, db *sql.DB, key string) (string, int) {
	var s string
	var a int
	if err := db.QueryRow(`SELECT state, attempt FROM job WHERE key = $1`, key).Scan(&s, &a); err != nil {
		t.Fatal(err)
	}
	return s, a
}

func TestAtomicCompletion(t *testing.T) {
	db := setup(t)
	ctx := context.Background()
	fail := map[string]error{"bad": errors.New("boom"), "perm": Permanent(errors.New("no")), "snooze": Snooze(time.Hour)}
	var discarded []string
	q := &Queue{DB: db, Worker: "w1", OnDiscard: func(_ context.Context, j Job, _ error) { discarded = append(discarded, j.Key) },
		Kinds: map[string]Kind{"k": {MaxAttempts: 2, Handler: func(ctx context.Context, tx *sql.Tx, j Job) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO effect VALUES ($1, 1)`, j.Key); err != nil {
				return err
			}
			return fail[j.Key]
		}}}}
	for _, k := range []string{"good", "bad", "perm", "snooze"} {
		if ok, err := Insert(ctx, db, "k", k, map[string]string{"x": k}, time.Time{}); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	if ok, _ := Insert(ctx, db, "k", "good", nil, time.Time{}); ok {
		t.Fatal("duplicate insert created a job")
	}
	for i := 0; i < 4; i++ {
		if ran, err := q.RunOne(ctx); !ran || err != nil {
			t.Fatal(ran, err)
		}
	}
	if s, a := state(t, db, "good"); s != "completed" || a != 1 || count(t, db, `SELECT count(*) FROM effect WHERE key = 'good'`) != 1 {
		t.Errorf("good: %s %d", s, a)
	}
	if s, a := state(t, db, "bad"); s != "available" || a != 1 || count(t, db, `SELECT count(*) FROM effect WHERE key = 'bad'`) != 0 {
		t.Errorf("bad after one failure: %s %d (its changes must roll back)", s, a)
	}
	if s, _ := state(t, db, "perm"); s != "discarded" {
		t.Errorf("permanent: %s", s)
	}
	if s, a := state(t, db, "snooze"); s != "available" || a != 0 || count(t, db, `SELECT count(*) FROM effect WHERE key = 'snooze'`) != 1 {
		t.Errorf("snooze: %s %d (changes kept, attempt not counted)", s, a)
	}
	// The retry waits for its backoff; bring it forward and fail it again.
	db.Exec(`UPDATE job SET run_at = now() WHERE key = 'bad'`)
	if ran, _ := q.RunOne(ctx); !ran {
		t.Fatal("retry did not run")
	}
	if s, a := state(t, db, "bad"); s != "discarded" || a != 2 {
		t.Errorf("bad after max attempts: %s %d", s, a)
	}
	if fmt.Sprint(discarded) != "[perm bad]" {
		t.Errorf("discarded %v", discarded)
	}
	if ran, _ := q.RunOne(ctx); ran {
		t.Error("ran a job that was not ready")
	}
}

func TestInsertInRolledBackTx(t *testing.T) {
	db := setup(t)
	ctx := context.Background()
	_ = store.InTx(ctx, db, func(tx *sql.Tx) error {
		_, _ = Insert(ctx, tx, "k", "x", nil, time.Time{})
		return errors.New("roll back")
	})
	if count(t, db, `SELECT count(*) FROM job`) != 0 {
		t.Fatal("a job survived its transaction's rollback")
	}
}

func TestLeaseExpiry(t *testing.T) {
	db := setup(t)
	ctx := context.Background()
	_, _ = Insert(ctx, db, "k", "crashed", nil, time.Time{})
	db.Exec(`UPDATE job SET state = 'running', attempt = 1, locked_by = 'dead', locked_until = now() - interval '1 second'`)
	q := &Queue{DB: db, Worker: "w2", Kinds: map[string]Kind{"k": {Handler: func(context.Context, *sql.Tx, Job) error { return nil }}}}
	if ran, err := q.RunOne(ctx); !ran || err != nil {
		t.Fatal(ran, err)
	}
	if s, a := state(t, db, "crashed"); s != "completed" || a != 2 {
		t.Errorf("%s %d", s, a)
	}
}

// TestExactlyOnce: two workers with four goroutines each drain 60 jobs; each
// job's effect is recorded exactly once.
func TestExactlyOnce(t *testing.T) {
	db := setup(t)
	ctx := context.Background()
	for i := 0; i < 60; i++ {
		_, _ = Insert(ctx, db, "k", fmt.Sprint(i), nil, time.Time{})
	}
	h := func(ctx context.Context, tx *sql.Tx, j Job) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO effect VALUES ($1, 1)`, j.Key)
		return err
	}
	wctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for _, w := range []string{"a", "b"} {
		q := &Queue{DB: db, Worker: w, Workers: 4, Poll: 10 * time.Millisecond, Kinds: map[string]Kind{"k": {Handler: h}}}
		wg.Add(1)
		go func() { defer wg.Done(); _ = q.Work(wctx) }()
	}
	deadline := time.Now().Add(20 * time.Second)
	for count(t, db, `SELECT count(*) FROM job WHERE state = 'completed'`) < 60 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	wg.Wait()
	if n := count(t, db, `SELECT count(*) FROM effect`); n != 60 {
		t.Fatalf("%d effects for 60 jobs", n)
	}
	if n := count(t, db, `SELECT count(DISTINCT key) FROM effect`); n != 60 {
		t.Fatalf("%d distinct", n)
	}
}
