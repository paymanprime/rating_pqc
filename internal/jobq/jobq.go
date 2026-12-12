// Package jobq is a job queue kept in PostgreSQL, in place of River (the
// plan's choice, which the build cannot fetch). It gives the property the
// plan relies on: a handler's database changes and the job's completion
// commit in one transaction, so a crash never leaves a check between states.
//
// Jobs are unique by (kind, key): inserting a job that exists does nothing,
// which makes every enqueue idempotent. Workers claim jobs with FOR UPDATE
// SKIP LOCKED under a lease; a lease that runs out (a crashed worker) puts
// the job back.
package jobq

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/store"
)

// Job is a claimed job.
type Job struct {
	ID      int64
	Kind    string
	Key     string
	Args    json.RawMessage
	Attempt int // 1 on the first run
}

// Handler does one job's work inside tx. Returning nil completes the job in
// the same transaction.
type Handler func(ctx context.Context, tx *sql.Tx, j Job) error

// Kind registers a handler with its limits.
type Kind struct {
	Handler     Handler
	Timeout     time.Duration // per run; the lease is a minute longer
	MaxAttempts int           // default 5
}

// Snooze asks for the job to run again after d without counting an attempt:
// the handler's changes are committed and the job waits (for example, for
// probe groups to report).
func Snooze(d time.Duration) error { return &snooze{d} }

type snooze struct{ d time.Duration }

func (s *snooze) Error() string { return fmt.Sprintf("snooze %v", s.d) }

// Permanent marks an error that retrying cannot fix: the job is discarded.
func Permanent(err error) error { return &permanent{err} }

type permanent struct{ err error }

func (p *permanent) Error() string { return "permanent: " + p.err.Error() }
func (p *permanent) Unwrap() error { return p.err }

// Insert enqueues a job unless one with the same kind and key exists. It
// reports whether a job was created. q may be a transaction, so a job can be
// enqueued atomically with the change that calls for it.
func Insert(ctx context.Context, q store.Querier, kind, key string, args any, runAt time.Time) (bool, error) {
	b, err := json.Marshal(args)
	if err != nil {
		return false, err
	}
	var at any = runAt
	if runAt.IsZero() {
		at = nil
	}
	res, err := q.ExecContext(ctx, `INSERT INTO job (kind, key, args, run_at) VALUES ($1, $2, $3, COALESCE($4, now()))
		ON CONFLICT (kind, key) DO NOTHING`, kind, key, b, at)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// Queue runs registered kinds.
type Queue struct {
	DB      *sql.DB
	Worker  string
	Kinds   map[string]Kind
	Poll    time.Duration // idle wait between claims; default 1 s
	Workers int           // concurrent jobs; default 4
	Log     *slog.Logger
	// OnDiscard is called when a job runs out of attempts, so its check can
	// be failed and the requester told.
	OnDiscard func(ctx context.Context, j Job, err error)
}

func (q *Queue) log() *slog.Logger {
	if q.Log != nil {
		return q.Log
	}
	return slog.Default()
}

func (q *Queue) kinds() []string {
	out := make([]string, 0, len(q.Kinds))
	for k := range q.Kinds {
		out = append(out, k)
	}
	return out
}

// Work claims and runs jobs until ctx ends.
func (q *Queue) Work(ctx context.Context) error {
	n := q.Workers
	if n == 0 {
		n = 4
	}
	poll := q.Poll
	if poll == 0 {
		poll = time.Second
	}
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				ran, err := q.RunOne(ctx)
				if err != nil && ctx.Err() == nil {
					q.log().Error("job queue", "err", err)
				}
				if !ran {
					t := time.NewTimer(poll)
					select {
					case <-t.C:
					case <-ctx.Done():
						t.Stop()
					}
				}
			}
		}()
	}
	wg.Wait()
	return ctx.Err()
}

// Reap returns jobs whose lease ran out to the queue.
func (q *Queue) Reap(ctx context.Context) (int64, error) {
	res, err := q.DB.ExecContext(ctx, `UPDATE job SET state = 'available', locked_by = NULL, locked_until = NULL,
		last_error = 'lease expired' WHERE state = 'running' AND locked_until < now()`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RunOne claims one ready job of a registered kind and runs it. It reports
// whether a job ran.
func (q *Queue) RunOne(ctx context.Context) (bool, error) {
	if _, err := q.Reap(ctx); err != nil {
		return false, err
	}
	var j Job
	var lease time.Duration
	err := store.InTx(ctx, q.DB, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(ctx, `SELECT id, kind, key, args, attempt FROM job
			WHERE state = 'available' AND run_at <= now() AND kind = ANY($1)
			ORDER BY run_at, id LIMIT 1 FOR UPDATE SKIP LOCKED`, pq.Array(q.kinds()))
		if err := row.Scan(&j.ID, &j.Kind, &j.Key, &j.Args, &j.Attempt); err != nil {
			return err
		}
		j.Attempt++
		lease = q.timeout(j.Kind) + time.Minute
		_, err := tx.ExecContext(ctx, `UPDATE job SET state = 'running', attempt = $2, locked_by = $3,
			locked_until = now() + $4::interval WHERE id = $1`, j.ID, j.Attempt, q.Worker, fmt.Sprintf("%d seconds", int(lease.Seconds())))
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	q.run(ctx, j)
	return true, nil
}

func (q *Queue) timeout(kind string) time.Duration {
	if t := q.Kinds[kind].Timeout; t > 0 {
		return t
	}
	return 5 * time.Minute
}

func (q *Queue) run(ctx context.Context, j Job) {
	k := q.Kinds[j.Kind]
	rctx, cancel := context.WithTimeout(ctx, q.timeout(j.Kind))
	defer cancel()
	start := time.Now()
	var sn *snooze
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("panic: %v", r)
			}
		}()
		return store.InTx(rctx, q.DB, func(tx *sql.Tx) error {
			herr := k.Handler(rctx, tx, j)
			if errors.As(herr, &sn) {
				_, err := tx.ExecContext(rctx, `UPDATE job SET state = 'available', attempt = attempt - 1, locked_by = NULL,
					locked_until = NULL, run_at = now() + $2::interval WHERE id = $1 AND locked_by = $3`,
					j.ID, fmt.Sprintf("%d milliseconds", sn.d.Milliseconds()), q.Worker)
				return err
			}
			if herr != nil {
				return herr
			}
			res, err := tx.ExecContext(rctx, `UPDATE job SET state = 'completed', finished_at = now(), locked_by = NULL,
				locked_until = NULL, last_error = NULL WHERE id = $1 AND state = 'running' AND locked_by = $2`, j.ID, q.Worker)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return errors.New("jobq: lost the lease before completing")
			}
			return nil
		})
	}()
	if err == nil {
		q.log().Debug("job done", "kind", j.Kind, "key", j.Key, "attempt", j.Attempt, "ms", time.Since(start).Milliseconds())
		return
	}
	max := k.MaxAttempts
	if max == 0 {
		max = 5
	}
	var perm *permanent
	discard := j.Attempt >= max || errors.As(err, &perm)
	backoff := time.Duration(math.Min(math.Pow(2, float64(j.Attempt)), 300)) * time.Second
	fctx, fcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer fcancel()
	if discard {
		_, _ = q.DB.ExecContext(fctx, `UPDATE job SET state = 'discarded', finished_at = now(), locked_by = NULL,
			locked_until = NULL, last_error = $2 WHERE id = $1`, j.ID, err.Error())
		q.log().Error("job discarded", "kind", j.Kind, "key", j.Key, "attempt", j.Attempt, "err", err)
		if q.OnDiscard != nil {
			q.OnDiscard(fctx, j, err)
		}
		return
	}
	_, _ = q.DB.ExecContext(fctx, `UPDATE job SET state = 'available', locked_by = NULL, locked_until = NULL,
		last_error = $2, run_at = now() + $3::interval WHERE id = $1`, j.ID, err.Error(), fmt.Sprintf("%d seconds", int(backoff.Seconds())))
	q.log().Warn("job failed; will retry", "kind", j.Kind, "key", j.Key, "attempt", j.Attempt, "err", err)
}
