// Package freecheck is the free check's pipeline (Stage 1 plan, "The
// pipeline"): a check is created by the web application, verified by the
// requester's button press, and then moves through discovery, probing,
// classification, rendering and delivery as jobs in the database queue. Each
// state change commits in the same transaction as the job that causes it.
package freecheck

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/discovery"
	"github.com/paymanprime/rating_pqc/discovery/normalise"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/pki/ccadb"
	"github.com/paymanprime/rating_pqc/pki/cdnranges"
	"github.com/paymanprime/rating_pqc/pki/ctsearch"
	"github.com/paymanprime/rating_pqc/pki/rootstore"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/refdata"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/store"
)

// States of a check.
const (
	StateSubmitted   = "submitted"
	StateVerified    = "verified"
	StateDiscovering = "discovering"
	StateProbing     = "probing"
	StateClassifying = "classifying"
	StateRendering   = "rendering"
	StateDelivered   = "delivered"
	StateExpired     = "expired"
	StateFailed      = "failed"
)

// Time limits from the plan.
const (
	VerifyTTL      = 24 * time.Hour
	ReportTTL      = 7 * 24 * time.Hour
	RetentionDays  = 30
	ProbeDeadline  = 45 * time.Minute // from verification: classify then, whatever has reported
	GroupResend    = 10 * time.Minute // a silent group goes to the other region
	GroupGiveUp    = 20 * time.Minute // a group silent this long is abandoned
	FetchWait      = 5 * time.Minute  // an issuer-fetch group silent this long is abandoned
	CertRetention  = 90 * 24 * time.Hour
	alarmCheckTime = 45 * time.Minute
)

// Sender puts probe groups on a region's FIFO queue.
type Sender interface {
	Send(ctx context.Context, region string, g probemsg.Group) error
}

// Objects is a bucket.
type Objects interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Put(ctx context.Context, key, contentType string, b []byte) error
	Delete(ctx context.Context, key string) error
}

// Mailer sends plain-text email and returns the provider's message ID.
type Mailer interface {
	Send(ctx context.Context, to string, e report.Email, tags map[string]string) (string, error)
}

// RefData supplies the reference data in force.
type RefData interface {
	RootStore(ctx context.Context) (*rootstore.Snapshot, *refdata.LastGood, error)
	CCADB(ctx context.Context) ([]ccadb.Entry, error)
	CDN(ctx context.Context) (cdnranges.Set, error)
	// LabAnchors are the lab PKI's roots, used only for checks the lab
	// command created while the lab_rootstore flag is on.
	LabAnchors(ctx context.Context) ([]*x509.Certificate, error)
}

// Deps is everything the jobs use.
type Deps struct {
	DB          *sql.DB
	CT          discovery.CT
	CTLimits    ctsearch.Limits
	DNS         discovery.DNS
	Guard       discovery.Guard
	Ref         RefData
	Probes      Sender
	Regions     []string // probe regions; the first attempt of a group goes to one, a retry to another
	Results     Objects
	Reports     Objects
	Mail        Mailer
	PDF         report.PDFRenderer
	PDFOptional bool // first in the plan's cut order: deliver HTML, CSV and JSON if the PDF fails
	TokenKey    []byte
	BaseURL     string
	Rule        classify.Rule
	Canary      *Canary
	Metrics     func(ctx context.Context, name string, value float64)
	Log         *slog.Logger
	Now         func() time.Time
}

func (d *Deps) now() time.Time {
	if d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

func (d *Deps) log() *slog.Logger {
	if d.Log != nil {
		return d.Log
	}
	return slog.Default()
}

func (d *Deps) metric(ctx context.Context, name string, v float64) {
	if d.Metrics != nil {
		d.Metrics(ctx, name, v)
	}
}

// ---------------------------------------------------------------- tokens

// Token kinds derived from the key. Verification tokens are random; status
// and report tokens are HMAC-SHA256 of the check ID under a secret key, so
// they can be derived again for a redirect or a retried email without being
// stored. Only their SHA-256 is kept in the database.
const (
	kindStatus = "status"
	kindReport = "report"
)

// RandomToken returns 32 random bytes, base64url.
func RandomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// DerivedToken returns the status or report token of a check.
func DerivedToken(key []byte, kind, checkID string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(kind + ":" + checkID))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Hash is what the database stores for a token.
func Hash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// StatusToken returns a check's status token.
func (d *Deps) StatusToken(checkID string) string {
	return DerivedToken(d.TokenKey, kindStatus, checkID)
}

// ReportToken returns a check's report token.
func (d *Deps) ReportToken(checkID string) string {
	return DerivedToken(d.TokenKey, kindReport, checkID)
}

// ---------------------------------------------------------------- flags

// Flags.
const (
	FlagPublic    = "free_check_public"
	FlagAllowlist = "preview_allowlist"
	FlagHold      = "hold_reports"
	FlagLab       = "lab_rootstore"
	// FlagProbeSetR01 adds P4 and the drop and draft tests to new checks
	// (Stage 2 plan, "Release"). Off returns to Stage 1's probe set within a
	// minute; a check keeps the probe set it started with.
	FlagProbeSetR01 = "probe_set_r01"
)

// Flag reads a flag's value into v.
func Flag(ctx context.Context, q store.Querier, name string, v any) error {
	var b []byte
	if err := q.QueryRowContext(ctx, `SELECT value FROM flag WHERE name = $1`, name).Scan(&b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// BoolFlag reads a boolean flag; a missing flag is false.
func BoolFlag(ctx context.Context, q store.Querier, name string) (bool, error) {
	var v bool
	err := Flag(ctx, q, name, &v)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return v, err
}

// SetFlag changes a flag and records who changed it, when and why.
func SetFlag(ctx context.Context, db *sql.DB, name string, value any, by, reason string) error {
	if by == "" || reason == "" {
		return errors.New("a flag change needs who and why")
	}
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return store.InTx(ctx, db, func(tx *sql.Tx) error {
		var old []byte
		err := tx.QueryRowContext(ctx, `SELECT value FROM flag WHERE name = $1 FOR UPDATE`, name).Scan(&old)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO flag (name, value, changed_by, changed_at) VALUES ($1, $2, $3, now())
			ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value, changed_by = EXCLUDED.changed_by, changed_at = now()`, name, b, by); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO flag_change (name, old_value, new_value, changed_by, reason) VALUES ($1, $2, $3, $4, $5)`,
			name, nullJSON(old), b, by, reason)
		return err
	})
}

func nullJSON(b []byte) any {
	if b == nil {
		return nil
	}
	return b
}

// ---------------------------------------------------------------- quotas

// Quotas from the plan's table, per UTC day.
var Quotas = map[string]int{
	"email":        3,
	"email_domain": 10,
	"source_net":   10,
	"total":        300,
}

// QuotaError says which quota a submission would exceed.
type QuotaError struct{ Scope string }

func (e *QuotaError) Error() string {
	switch e.Scope {
	case "email":
		return "this email address has had its three checks for today"
	case "email_domain":
		return "your organisation has had its ten checks for today"
	case "source_net":
		return "your network has had its ten checks for today"
	case "total":
		return "the free check has reached today's limit; please try again tomorrow"
	case "pending":
		return "a check for this email address is waiting for confirmation; use the link in that email first"
	}
	return "quota exceeded"
}

// SourceNet is the submitter's /24 (IPv4) or /48 (IPv6).
func SourceNet(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p
}

func takeQuota(ctx context.Context, tx *sql.Tx, scope, key string) error {
	var n int
	err := tx.QueryRowContext(ctx, `INSERT INTO quota (scope, key, day, count) VALUES ($1, $2, (now() AT TIME ZONE 'UTC')::date, 1)
		ON CONFLICT (scope, key, day) DO UPDATE SET count = quota.count + 1 WHERE quota.count < $3
		RETURNING count`, scope, key, Quotas[scope]).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return &QuotaError{scope}
	}
	return err
}

// ---------------------------------------------------------------- creation

// NewCheck is a validated submission.
type NewCheck struct {
	Email       string
	EmailDomain string
	Source      netip.Addr
	Lines       []normalise.Line
	Lab         bool
	// ProbeSet fixes a lab check's probe set at creation, whatever
	// probe_set_r01 says (the load test, U-10). Empty: from the flag.
	ProbeSet string
}

// Created is what the web application needs after a submission.
type Created struct {
	ID          string
	VerifyToken string
	StatusToken string
}

// ErrNoNames means a submission has no acceptable line.
var ErrNoNames = errors.New("no line names a domain or host we can check")

// Create stores a check and its lines, taking the quotas in the same
// transaction, and calls send (the verification email) before committing:
// if the email cannot be sent, nothing is stored and no quota is used.
func (d *Deps) Create(ctx context.Context, nc NewCheck, send func(c Created) error) (Created, error) {
	if len(normalise.Accepted(nc.Lines)) == 0 {
		return Created{}, ErrNoNames
	}
	id, err := newUUID()
	if err != nil {
		return Created{}, err
	}
	c := Created{ID: id, VerifyToken: RandomToken(), StatusToken: d.StatusToken(id)}
	err = store.InTx(ctx, d.DB, func(tx *sql.Tx) error {
		if !nc.Lab {
			var pending int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM free_check WHERE email = $1 AND state = 'submitted' AND created_at > now() - interval '24 hours'`,
				nc.Email).Scan(&pending); err != nil {
				return err
			}
			if pending >= 1 {
				return &QuotaError{"pending"}
			}
			for _, q := range []struct{ scope, key string }{{"email", nc.Email}, {"email_domain", nc.EmailDomain},
				{"source_net", SourceNet(nc.Source).String()}, {"total", "all"}} {
				if err := takeQuota(ctx, tx, q.scope, q.key); err != nil {
					return err
				}
			}
		}
		var probeSet *string
		if nc.ProbeSet != "" {
			if !nc.Lab || (nc.ProbeSet != probemsg.ProbeSetR0 && nc.ProbeSet != probemsg.ProbeSetR01) {
				return fmt.Errorf("probe set %q: only a lab check may name one, and only r0 or r0.1", nc.ProbeSet)
			}
			probeSet = &nc.ProbeSet
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO free_check (id, email, email_domain, source_net, state, verify_hash, status_hash, lab, probe_set)
			VALUES ($1, $2, $3, $4, 'submitted', $5, $6, $7, $8)`,
			id, nc.Email, nc.EmailDomain, SourceNet(nc.Source).String(), Hash(c.VerifyToken), Hash(c.StatusToken), nc.Lab, probeSet); err != nil {
			return err
		}
		for _, l := range nc.Lines {
			if l.Kind == normalise.Skip {
				continue
			}
			var name, domain, reason any
			if l.Name != "" {
				name = l.Name
				if dom, err := normalise.PSL(l.Name); err == nil {
					domain = dom
				}
			}
			if l.Reason != "" {
				reason = l.Reason
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO check_line (check_id, line_no, raw, name, kind, reason, domain) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
				id, l.No, l.Raw, name, string(l.Kind), reason, domain); err != nil {
				return err
			}
		}
		return send(c)
	})
	if err != nil {
		return Created{}, err
	}
	return c, nil
}

func newUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0F | 0x40
	b[8] = b[8]&0x3F | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// Verification errors.
var (
	ErrBadToken = errors.New("this link is not valid")
	ErrUsed     = errors.New("this link has already been used")
	ErrExpired  = errors.New("this link has expired; please submit the check again")
)

// Verify starts a check: it is the only way a check is ever probed. The token
// works once, within 24 hours. It returns the check's status token.
func (d *Deps) Verify(ctx context.Context, token string) (string, error) {
	var id string
	err := store.InTx(ctx, d.DB, func(tx *sql.Tx) error {
		var state string
		var created time.Time
		err := tx.QueryRowContext(ctx, `SELECT id, state, created_at FROM free_check WHERE verify_hash = $1 FOR UPDATE`, Hash(token)).Scan(&id, &state, &created)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrBadToken
		}
		if err != nil {
			return err
		}
		if state != StateSubmitted {
			return ErrUsed
		}
		if d.now().Sub(created) > VerifyTTL {
			return ErrExpired
		}
		if _, err := tx.ExecContext(ctx, `UPDATE free_check SET state = 'verified', verified_at = $2, probe_deadline = $3 WHERE id = $1`,
			id, d.now(), d.now().Add(ProbeDeadline)); err != nil {
			return err
		}
		_, err = jobq.Insert(ctx, tx, KindPlanDiscovery, id, checkArgs{CheckID: id}, time.Time{})
		return err
	})
	if err != nil {
		return "", err
	}
	return d.StatusToken(id), nil
}

// checkArgs are the arguments of most jobs.
type checkArgs struct {
	CheckID string `json:"check_id"`
}
