package monitor

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
)

// Deps wires monitoring into the worker's job queue.
type Deps struct {
	DB         *sql.DB
	Planner    *Planner
	Dispatcher *Dispatcher
	Ingester   *Ingester
	Now        func() time.Time
	Log        *slog.Logger
	// Metric reports a number to CloudWatch (dispatch counts); nil drops it.
	Metric func(ctx context.Context, name string, v float64)
}

func (d *Deps) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

type ingestArgs struct {
	Key string `json:"key"`
}

type planArgs struct {
	Day string `json:"day"`
}

// Register adds monitoring's jobs. Re-scoring (KindRescoreTarget) is the
// ratings package's.
func (d *Deps) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindPlan] = jobq.Kind{Handler: d.plan, Timeout: 10 * time.Minute, MaxAttempts: 5}
	q.Kinds[KindDispatch] = jobq.Kind{Handler: d.dispatch, Timeout: 2 * time.Minute, MaxAttempts: 1}
	q.Kinds[KindIngest] = jobq.Kind{Handler: d.ingest, Timeout: 2 * time.Minute}
	q.Kinds[KindShared] = jobq.Kind{Handler: d.shared, Timeout: 2 * time.Minute, MaxAttempts: 1}
	q.Kinds[KindResidencyGuard] = jobq.Kind{Handler: d.residencyGuard, Timeout: time.Minute, MaxAttempts: 1}
	q.Kinds[KindFreshness] = jobq.Kind{Handler: d.freshness, Timeout: 2 * time.Minute, MaxAttempts: 1}
}

// Schedule queues this minute's dispatch, today's plan (once: the plan of a
// day already written changes nothing) and, from 20:00 UTC, tomorrow's.
func (d *Deps) Schedule(ctx context.Context) error {
	now := d.now().UTC()
	if _, err := jobq.Insert(ctx, d.DB, KindDispatch, now.Truncate(time.Minute).Format(time.RFC3339), struct{}{}, time.Time{}); err != nil {
		return err
	}
	if _, err := jobq.Insert(ctx, d.DB, KindShared, now.Truncate(time.Minute).Format(time.RFC3339), struct{}{}, time.Time{}); err != nil {
		return err
	}
	if _, err := jobq.Insert(ctx, d.DB, KindResidencyGuard, now.Truncate(time.Hour).Format(time.RFC3339), struct{}{}, time.Time{}); err != nil {
		return err
	}
	if _, err := jobq.Insert(ctx, d.DB, KindFreshness, now.Truncate(time.Hour).Format(time.RFC3339), struct{}{}, now.Truncate(time.Hour).Add(20*time.Minute)); err != nil {
		return err
	}
	days := []time.Time{now}
	if now.Hour() >= 20 {
		days = append(days, now.Add(24*time.Hour))
	}
	for _, day := range days {
		k := day.Format("2006-01-02")
		if _, err := jobq.Insert(ctx, d.DB, KindPlan, k, planArgs{Day: k}, time.Time{}); err != nil {
			return err
		}
	}
	return nil
}

// EnqueueIngest queues one result object's ingest.
func (d *Deps) EnqueueIngest(ctx context.Context, key string) error {
	_, err := jobq.Insert(ctx, d.DB, KindIngest, key, ingestArgs{Key: key}, time.Time{})
	return err
}

func (d *Deps) plan(ctx context.Context, _ *sql.Tx, j jobq.Job) error {
	var a planArgs
	if err := json.Unmarshal(j.Args, &a); err != nil {
		return jobq.Permanent(err)
	}
	day, err := time.Parse("2006-01-02", a.Day)
	if err != nil {
		return jobq.Permanent(err)
	}
	n, err := d.Planner.PlanDay(ctx, day)
	if err == nil && d.Log != nil {
		d.Log.Info("monitoring planned", "day", a.Day, "jobs", n)
	}
	return err
}

func (d *Deps) dispatch(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
	st, err := d.Dispatcher.Run(ctx)
	if err != nil {
		return err
	}
	if d.Metric != nil {
		d.Metric(ctx, "MonitorGroupsSent", float64(st.Sent))
		d.Metric(ctx, "MonitorGroupsWaiting", float64(st.Waiting))
		d.Metric(ctx, "MonitorSendFailures", float64(st.SendFailed))
	}
	if st.SendFailed > 0 && d.Log != nil {
		d.Log.Warn("monitor groups not sent; they stay planned", "count", st.SendFailed, "err", st.LastSendError)
	}
	return nil
}

func (d *Deps) ingest(ctx context.Context, _ *sql.Tx, j jobq.Job) error {
	var a ingestArgs
	if err := json.Unmarshal(j.Args, &a); err != nil {
		return jobq.Permanent(err)
	}
	return d.Ingester.Ingest(ctx, a.Key)
}

// ResultKeys reads an S3 event notification and returns the monitor result
// keys it names (results/monitor/...).
func ResultKeys(body []byte) ([]string, error) {
	var ev struct {
		Records []struct {
			EventName string `json:"eventName"`
			S3        struct {
				Object struct {
					Key string `json:"key"`
				} `json:"object"`
			} `json:"s3"`
		} `json:"Records"`
	}
	if err := json.Unmarshal(body, &ev); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range ev.Records {
		if !strings.HasPrefix(r.EventName, "ObjectCreated:") {
			continue
		}
		k, err := url.QueryUnescape(r.S3.Object.Key)
		if err != nil {
			return nil, fmt.Errorf("monitor: event key: %w", err)
		}
		if strings.HasPrefix(k, "results/monitor/") {
			out = append(out, k)
		}
	}
	return out, nil
}
