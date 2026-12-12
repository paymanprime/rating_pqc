package platform

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// KindMeter is the hourly metering job: cut each platform's uncounted
// requests into a batch, then send every unsent batch.
const KindMeter = "platform_meter"

// UnsentAlarm is how old an unsent batch may be before it pages: well
// inside the 24 hours in which Stripe refuses a repeated identifier.
const UnsentAlarm = 12 * time.Hour

type Jobs struct {
	DB     *sql.DB
	Sink   MeterSink // nil: batches are cut, not sent
	Now    func() time.Time
	Metric func(ctx context.Context, name string, v float64)
	Log    *slog.Logger
}

func (j *Jobs) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

func (j *Jobs) log() *slog.Logger {
	if j.Log != nil {
		return j.Log
	}
	return slog.Default()
}

func (j *Jobs) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindMeter] = jobq.Kind{Handler: j.meter, Timeout: 10 * time.Minute}
}

// Schedule queues this hour's metering.
func (j *Jobs) Schedule(ctx context.Context) error {
	now := j.now().UTC()
	_, err := jobq.Insert(ctx, j.DB, KindMeter, now.Format("2006-01-02T15"), struct{}{}, now.Truncate(time.Hour).Add(2*time.Minute))
	return err
}

func (j *Jobs) meter(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
	_, err := j.Cut(ctx)
	if err != nil {
		return err
	}
	_, err = j.Send(ctx)
	return err
}

// Batch is one cut batch.
type Batch struct {
	ID, Platform string
	Requests     int
	Records      int64
	CutAt        time.Time
}

// Cut makes a batch of each platform's uncounted requests. Requests that
// arrive while a batch is cut go into the next one.
func (j *Jobs) Cut(ctx context.Context) ([]Batch, error) {
	var out []Batch
	err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var ps []string
		rs, err := tx.QueryContext(ctx, `SELECT platform_id::text FROM pqr.platform_usage_due()`)
		if err != nil {
			return err
		}
		for rs.Next() {
			var p string
			if err := rs.Scan(&p); err != nil {
				rs.Close()
				return err
			}
			ps = append(ps, p)
		}
		rs.Close()
		for _, p := range ps {
			// One call: SELECT * FROM f() evaluates f once (its columns read
			// as (f()).* would run it once per column).
			rs, err := tx.QueryContext(ctx, `SELECT id::text, platform_id::text, requests, records, cut_at FROM pqr.platform_usage_cut($1)`, p)
			if err != nil {
				return err
			}
			for rs.Next() {
				var b Batch
				if err := rs.Scan(&b.ID, &b.Platform, &b.Requests, &b.Records, &b.CutAt); err != nil {
					rs.Close()
					return err
				}
				out = append(out, b)
			}
			rs.Close()
		}
		return nil
	})
	return out, err
}

// SendReport is what one send did.
type SendReport struct {
	Sent, Duplicates, Empty, Failed int
	OldestUnsent                    time.Duration
}

// Send sends every unsent batch, oldest first, each as one meter event
// whose identifier is the batch ID, and marks it sent once the meter has
// it. A batch sent before a crash and sent again is refused by the meter
// as a duplicate, which counts as sent.
func (j *Jobs) Send(ctx context.Context) (SendReport, error) {
	var rep SendReport
	type unsent struct {
		id, platform, customer string
		records                int64
		cutAt                  time.Time
	}
	var us []unsent
	err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT id::text, platform_id::text, stripe_customer, records, cut_at FROM pqr.platform_usage_unsent()`)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var u unsent
			if err := rs.Scan(&u.id, &u.platform, &u.customer, &u.records, &u.cutAt); err != nil {
				return err
			}
			us = append(us, u)
		}
		return rs.Err()
	})
	if err != nil {
		return rep, err
	}
	now := j.now()
	for _, u := range us {
		var sendErr error
		switch {
		case u.records == 0:
			rep.Empty++ // nothing to bill: requests that returned no records
		case j.Sink == nil:
			sendErr = errors.New("no meter configured")
		case u.customer == "":
			sendErr = errors.New("the platform has no Stripe customer")
		default:
			sendErr = j.Sink.Send(ctx, MeterEvent{Identifier: u.id, Customer: u.customer, Value: u.records, Timestamp: u.cutAt})
			if errors.Is(sendErr, ErrDuplicate) {
				rep.Duplicates++
				sendErr = nil
			} else if sendErr == nil {
				rep.Sent++
			}
		}
		if sendErr != nil {
			rep.Failed++
			if age := now.Sub(u.cutAt); age > rep.OldestUnsent {
				rep.OldestUnsent = age
			}
			j.log().Warn("platform: a usage batch was not sent", "batch", u.id, "platform", u.platform, "err", sendErr)
		}
		errText := ""
		if sendErr != nil {
			errText = sendErr.Error()
		}
		if err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `SELECT pqr.platform_usage_mark($1, $2, $3)`, u.id, sendErr == nil, errText)
			return err
		}); err != nil {
			return rep, err
		}
	}
	if j.Metric != nil {
		j.Metric(ctx, "MeterBatchesSent", float64(rep.Sent))
		j.Metric(ctx, "MeterOldestUnsentHours", rep.OldestUnsent.Hours())
	}
	return rep, nil
}

// MonthLine is one platform's month: our total against the meter's.
type MonthLine struct {
	Platform, Name, Customer string
	Batches, Unsent          int64
	Ours, Meter              int64
	Equal                    bool
}

// Reconcile compares each platform's total for the month starting at from
// with the meter's (D-2). A difference means a batch was billed twice (a
// resend more than 24 hours later) or never: cancel or send it with a
// meter event adjustment (docs/runbooks/data-api.md).
func (j *Jobs) Reconcile(ctx context.Context, from time.Time) ([]MonthLine, error) {
	if j.Sink == nil {
		return nil, errors.New("platform: no meter configured")
	}
	from = time.Date(from.Year(), from.Month(), 1, 0, 0, 0, 0, time.UTC)
	to := from.AddDate(0, 1, 0)
	var ls []MonthLine
	err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT platform_id::text, name, stripe_customer, batches, unsent, records FROM pqr.platform_usage_month($1, $2)`, from, to)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var l MonthLine
			if err := rs.Scan(&l.Platform, &l.Name, &l.Customer, &l.Batches, &l.Unsent, &l.Ours); err != nil {
				return err
			}
			ls = append(ls, l)
		}
		return rs.Err()
	})
	if err != nil {
		return nil, err
	}
	for i := range ls {
		if ls[i].Customer == "" {
			ls[i].Equal = ls[i].Ours == 0
			continue
		}
		t, err := j.Sink.Total(ctx, ls[i].Customer, from, to)
		if err != nil {
			return ls, fmt.Errorf("platform: %s: %w", ls[i].Name, err)
		}
		ls[i].Meter, ls[i].Equal = t, t == ls[i].Ours && ls[i].Unsent == 0
	}
	return ls, nil
}
