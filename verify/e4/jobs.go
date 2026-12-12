package e4

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// KindRechallenge is the daily job that issues challenges at random times,
// so E4 stays fresh and a supplier cannot keep a special server ready for a
// test it can predict (Stage 4 plan, "The container").
const KindRechallenge = "e4_rechallenge"

// Rechallenge window: an endpoint whose latest passing evidence is between
// MinAge and Fresh old is challenged again, on a day hashed from the endpoint
// and the month, so the day differs between endpoints and months.
const MinAge = 21 * 24 * time.Hour

// Mailer sends one email.
type Mailer interface {
	Send(ctx context.Context, to string, e report.Email, tags map[string]string) (string, error)
}

// Jobs is the scheduler's side.
type Jobs struct {
	DB      *sql.DB
	Mail    Mailer
	Image   string // the container image by digest
	Upload  string // the public upload address
	BaseURL string
	Now     func() time.Time
	Log     *slog.Logger
	// On reports the global "signed_handshake" flag.
	On func(ctx context.Context) (bool, error)
}

func (j *Jobs) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

// Register adds the job kind.
func (j *Jobs) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindRechallenge] = jobq.Kind{Handler: j.rechallenge, Timeout: 10 * time.Minute}
}

// Schedule queues today's run at 13:00 UTC.
func (j *Jobs) Schedule(ctx context.Context) error {
	day := j.now().UTC().Truncate(24 * time.Hour)
	_, err := jobq.Insert(ctx, j.DB, KindRechallenge, day.Format("2006-01-02"), struct{}{}, day.Add(13*time.Hour))
	return err
}

// DueOn reports whether an endpoint is re-challenged on day, given the age
// of its latest passing evidence: once in the window, on its hashed day.
func DueOn(supplier, endpoint string, last, day time.Time) bool {
	age := day.Sub(last)
	if age < MinAge || age > Fresh {
		return false
	}
	h := sha256.Sum256([]byte(supplier + "\x00" + endpoint + "\x00" + day.Format("2006-01")))
	span := int((Fresh - MinAge).Hours() / 24) // days in the window
	pick := MinAge + time.Duration(binary.BigEndian.Uint32(h[:])%uint32(span))*24*time.Hour
	return age >= pick && age < pick+24*time.Hour || age >= Fresh-24*time.Hour // the last day catches a missed pick
}

type due struct {
	supplier, protocol, host, endpoint string
	port                               int
	last                               time.Time
}

func (j *Jobs) rechallenge(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
	if j.On != nil {
		on, err := j.On(ctx)
		if err != nil || !on {
			return err
		}
	}
	day := j.now().UTC()
	var list []due
	err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (supplier_id, protocol, endpoint) supplier_id::text, protocol, host, port, endpoint, checked_at
			FROM pqr.handshake_evidence WHERE passed ORDER BY supplier_id, protocol, endpoint, checked_at DESC`)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var d due
			if err := rs.Scan(&d.supplier, &d.protocol, &d.host, &d.port, &d.endpoint, &d.last); err != nil {
				return err
			}
			if DueOn(d.supplier, d.endpoint, d.last, day) {
				list = append(list, d)
			}
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	for _, d := range list {
		if err := j.issue(ctx, d); err != nil {
			if j.Log != nil {
				j.Log.Warn("re-challenge", "supplier", d.supplier, "endpoint", d.endpoint, "err", err)
			}
		}
	}
	return nil
}

// issue draws a scheduled challenge and emails the supplier's contacts the
// command, unless a challenge for the endpoint is already open.
func (j *Jobs) issue(ctx context.Context, d due) error {
	var value []byte
	var exp time.Time
	var emails []string
	err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var open bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pqr.challenge WHERE supplier_id = $1 AND endpoint = $2
			AND protocol = $3 AND used_at IS NULL AND expires_at > now())`, d.supplier, d.endpoint, d.protocol).Scan(&open); err != nil || open {
			return err
		}
		var err error
		if value, _, exp, err = Issue(ctx, tx, d.supplier, d.protocol, d.host, d.port); err != nil {
			return err
		}
		rs, err := tx.QueryContext(ctx, `SELECT email FROM pqr.supplier_contact_emails($1)`, d.supplier)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var e string
			if err := rs.Scan(&e); err != nil {
				return err
			}
			emails = append(emails, e)
		}
		return rs.Err()
	})
	if err != nil || value == nil || j.Mail == nil {
		return err
	}
	msg := RechallengeEmail(d.endpoint, Command(j.Image, d.protocol, d.host, d.port, value, j.Upload), exp, j.BaseURL)
	for _, e := range emails {
		if _, err := j.Mail.Send(ctx, e, msg, map[string]string{"kind": "e4-rechallenge"}); err != nil {
			return err
		}
	}
	return nil
}

// RechallengeEmail asks a supplier to run the container again.
func RechallengeEmail(endpoint, command string, expires time.Time, baseURL string) report.Email {
	return report.Email{
		Subject: "Please renew the signed-handshake evidence for " + endpoint,
		Text: strings.TrimSpace(fmt.Sprintf(`Your signed-handshake evidence for %s is due for renewal. Evidence is renewed on
challenges issued at random times, so that it shows what the endpoint does day to day.

Run this inside your network before %s:

  %s

The container connects only to the endpoint and to our upload address, and stops
before any application data exists. Without renewal the evidence lapses 45 days
after it was last checked, and the endpoint counts as not observed.

Your evidence page: %s/portal/evidence
`, endpoint, expires.UTC().Format("Monday 2 January 15:04 UTC"), command, strings.TrimSuffix(baseURL, "/"))),
	}
}
