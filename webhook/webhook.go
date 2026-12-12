// Package webhook pushes changes to a buyer's systems (Stage 4 plan, "API,
// keys and webhooks"): rating.changed, triage.changed, dispute.updated and
// event.published. An event is queued in the transaction that made the
// change, one delivery per subscribed webhook; the sender posts each with a
// PQR-Signature header and retries with backoff for 24 hours, after which
// the delivery shows as failed in the buyer's settings.
package webhook

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/probe/guard"
	"github.com/paymanprime/rating_pqc/tenancy"
	"github.com/paymanprime/rating_pqc/web/api/apiauth"
)

// The events.
const (
	RatingChanged  = "rating.changed"
	TriageChanged  = "triage.changed"
	DisputeUpdated = "dispute.updated"
	EventPublished = "event.published"
)

// Events lists them, in the order the settings page shows them.
var Events = []string{RatingChanged, TriageChanged, DisputeUpdated, EventPublished}

// KindDeliver posts one delivery.
const KindDeliver = "webhook_deliver"

// GiveUp is how long a delivery is retried.
const GiveUp = 24 * time.Hour

// Envelope is a delivery's body. ID names the event, and is the same for
// every webhook it goes to; the delivery's own identifier is in the
// signature header.
type Envelope struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	Created time.Time       `json:"created"`
	Tenant  string          `json:"tenant"`
	Data    json.RawMessage `json:"data"`
}

// NewID returns a random identifier of the form the receivers accept:
// letters, digits, "_" and "-" only.
func NewID(prefix string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b[:])
}

// ValidURL checks a webhook address: HTTPS on port 443, a host name rather
// than an address, no user information or fragment.
func ValidURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2000 {
		return errors.New("not a URL")
	}
	host := u.Hostname()
	switch {
	case u.Scheme != "https":
		return errors.New("the address must start https://")
	case u.User != nil || u.Fragment != "" || u.Opaque != "":
		return errors.New("the address may not carry a user name or a fragment")
	case host == "" || !strings.Contains(host, ".") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local"):
		return errors.New("the address needs a public host name")
	case net.ParseIP(host) != nil:
		return errors.New("give a host name, not an IP address")
	case u.Port() != "" && u.Port() != "443":
		return errors.New("webhooks are sent to port 443 only")
	}
	return nil
}

type target struct{ webhook, tenant string }

// Publish queues an event about one tenant for each of its webhooks that
// asked for it. tx acts as the tenant's system principal (the worker).
func Publish(ctx context.Context, tx *sql.Tx, tenant, event string, data any, now time.Time) error {
	rs, err := tx.QueryContext(ctx, `SELECT id::text, tenant_id::text FROM pqr.webhook
		WHERE tenant_id = $1 AND disabled_at IS NULL AND $2 = ANY (events) ORDER BY id`, tenant, event)
	if err != nil {
		return err
	}
	return enqueue(ctx, tx, rs, event, data, now)
}

// PublishSupplier queues an event about a supplier for every tenant with the
// supplier on its list. tx acts as the service.
func PublishSupplier(ctx context.Context, tx *sql.Tx, supplier, event string, data any, now time.Time) error {
	rs, err := tx.QueryContext(ctx, `SELECT webhook_id::text, tenant_id::text FROM pqr.webhook_targets($1, $2)`, supplier, event)
	if err != nil {
		return err
	}
	return enqueue(ctx, tx, rs, event, data, now)
}

// PublishAll queues an event for every webhook that asked for it. tx acts
// as the service.
func PublishAll(ctx context.Context, tx *sql.Tx, event string, data any, now time.Time) error {
	rs, err := tx.QueryContext(ctx, `SELECT webhook_id::text, tenant_id::text FROM pqr.webhook_targets_all($1)`, event)
	if err != nil {
		return err
	}
	return enqueue(ctx, tx, rs, event, data, now)
}

func enqueue(ctx context.Context, tx *sql.Tx, rs *sql.Rows, event string, data any, now time.Time) error {
	var ts []target
	for rs.Next() {
		var t target
		if err := rs.Scan(&t.webhook, &t.tenant); err != nil {
			rs.Close()
			return err
		}
		ts = append(ts, t)
	}
	rs.Close()
	if err := rs.Err(); err != nil || len(ts) == 0 {
		return err
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	eventID := NewID("evt_")
	for _, t := range ts {
		body, err := json.Marshal(Envelope{ID: eventID, Type: event, Created: now.UTC().Truncate(time.Second), Tenant: t.tenant, Data: raw})
		if err != nil {
			return err
		}
		id := NewID("dlv_")
		if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.webhook_delivery (id, webhook_id, tenant_id, event, body) VALUES ($1, $2, $3, $4, $5)`,
			id, t.webhook, t.tenant, event, body); err != nil {
			return err
		}
		if _, err := jobq.Insert(ctx, tx, KindDeliver, id, deliverArgs{Delivery: id}, time.Time{}); err != nil {
			return err
		}
	}
	return nil
}

type deliverArgs struct {
	Delivery string `json:"delivery"`
}

// Sender posts deliveries.
type Sender struct {
	DB     *sql.DB
	Client *http.Client // nil: Client()
	Now    func() time.Time
	Log    *slog.Logger
}

// Client is the sender's HTTP client: no proxy, no redirects, and every
// connection checked against the probes' address guard after resolution,
// so a webhook cannot reach our own network or the metadata service.
func Client() *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: guard.Control()}
	return &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second, MaxIdleConns: 20, IdleConnTimeout: 60 * time.Second, Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (s *Sender) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Register adds the delivery job.
func (s *Sender) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindDeliver] = jobq.Kind{Handler: s.run, Timeout: time.Minute, MaxAttempts: 10} // snoozes are not attempts
}

// Backoff is the wait after the n-th failed attempt: half a minute, doubling,
// at most two hours.
func Backoff(n int) time.Duration {
	d := 30 * time.Second
	for i := 1; i < n && d < 2*time.Hour; i++ {
		d *= 2
	}
	if d > 2*time.Hour {
		d = 2 * time.Hour
	}
	return d
}

func (s *Sender) run(ctx context.Context, _ *sql.Tx, job jobq.Job) error {
	var a deliverArgs
	if err := json.Unmarshal(job.Args, &a); err != nil || a.Delivery == "" {
		return jobq.Permanent(errors.New("webhook: bad arguments"))
	}
	wait, err := s.Deliver(ctx, a.Delivery)
	if err != nil {
		return err
	}
	if wait > 0 {
		return jobq.Snooze(wait)
	}
	return nil
}

// Deliver makes one attempt. It returns how long to wait before the next,
// or zero when the delivery is done (delivered or given up).
func (s *Sender) Deliver(ctx context.Context, id string) (time.Duration, error) {
	var webhook, event string
	var body []byte
	var created time.Time
	var attempts int
	var done bool
	var dest string
	var secrets [][]byte
	err := tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT webhook_id::text, event, body, created_at, attempts, delivered_at IS NOT NULL OR failed_at IS NOT NULL
			FROM pqr.webhook_delivery WHERE id = $1`, id).Scan(&webhook, &event, &body, &created, &attempts, &done); err != nil {
			return err
		}
		var secret, old []byte
		err := tx.QueryRowContext(ctx, `SELECT url, secret, old_secret FROM pqr.webhook_secrets($1)`, webhook).Scan(&dest, &secret, &old)
		if errors.Is(err, sql.ErrNoRows) {
			dest = "" // disabled since
			return nil
		}
		secrets = [][]byte{secret}
		if old != nil {
			secrets = append(secrets, old)
		}
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, jobq.Permanent(fmt.Errorf("webhook: no delivery %s", id))
	}
	if err != nil || done {
		return 0, err
	}
	now := s.now()
	if dest == "" {
		return 0, s.record(ctx, id, 0, "the webhook was disabled", now, 0, true, false)
	}
	status, msg := s.post(ctx, dest, id, event, body, secrets, now)
	ok := status >= 200 && status < 300
	giveUp := !ok && now.Add(Backoff(attempts+1)).Sub(created) > GiveUp
	if err := s.record(ctx, id, status, msg, now, Backoff(attempts+1), giveUp, ok); err != nil {
		return 0, err
	}
	if ok || giveUp {
		if giveUp && s.Log != nil {
			s.Log.Warn("webhook delivery failed for 24 hours", "delivery", id, "status", status, "err", msg)
		}
		return 0, nil
	}
	return Backoff(attempts + 1), nil
}

func (s *Sender) post(ctx context.Context, dest, id, event string, body []byte, secrets [][]byte, now time.Time) (int, string) {
	if err := ValidURL(dest); err != nil {
		return 0, err.Error()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dest, bytes.NewReader(body))
	if err != nil {
		return 0, err.Error()
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "pqr-webhooks/1")
	req.Header.Set("PQR-Event", event)
	req.Header.Set("PQR-Signature", apiauth.Sign(secrets, id, body, now))
	c := s.Client
	if c == nil {
		c = Client()
	}
	resp, err := c.Do(req)
	if err != nil {
		msg := err.Error()
		if errors.Is(err, guard.ErrRefused) {
			msg = "the address resolves to a network we do not send to"
		}
		return 0, truncate(msg, 300)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, ""
}

func (s *Sender) record(ctx context.Context, id string, status int, msg string, now time.Time, next time.Duration, failed, delivered bool) error {
	return tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var st any
		if status != 0 {
			st = status
		}
		_, err := tx.ExecContext(ctx, `UPDATE pqr.webhook_delivery SET attempts = attempts + 1, last_status = $2, last_error = NULLIF($3, ''),
			delivered_at = CASE WHEN $4 THEN $6::timestamptz END, failed_at = CASE WHEN $5 THEN $6::timestamptz END,
			next_at = $6::timestamptz + make_interval(secs => $7)
			WHERE id = $1 AND delivered_at IS NULL AND failed_at IS NULL`,
			id, st, msg, delivered, failed, now, next.Seconds())
		return err
	})
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
