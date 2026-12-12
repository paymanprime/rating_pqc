package dispute

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/probe/record"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/store"
	"github.com/paymanprime/rating_pqc/tenancy"
	"github.com/paymanprime/rating_pqc/webhook"
)

// Start is when a dispute's clocks start: at once within business hours
// (09:00 to 17:00 US Eastern on a business day), otherwise at 09:00 on the
// next business day.
func Start(t time.Time) time.Time {
	t = t.In(Eastern)
	day := time.Date(t.Year(), t.Month(), t.Day(), 9, 0, 0, 0, Eastern)
	if BusinessDay(t) {
		if t.Before(day) {
			return day
		}
		if t.Hour() < 17 {
			return t
		}
	}
	day = day.AddDate(0, 0, 1)
	for !BusinessDay(day) {
		day = day.AddDate(0, 0, 1)
	}
	return day
}

// Subjects a dispute can be about.
var Subjects = map[string]string{
	"observation": "Something we measured on an endpoint",
	"grade":       "How an answer or document was graded",
	"attribution": "Whether an endpoint is yours",
	"other":       "Anything else in a rating",
}

// Input is what a supplier gives to open a dispute.
type Input struct {
	Subject, Finding, Endpoint, Reason, Artefact string
}

// UserError is a refusal to show the person as it is.
type UserError struct{ Msg string }

func (e *UserError) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &UserError{fmt.Sprintf(f, a...)} }

// ParseEndpoint reads "host:port/protocol".
func ParseEndpoint(s string) (host string, port int, protocol string, err error) {
	hp, proto, ok := strings.Cut(strings.TrimSpace(strings.ToLower(s)), "/")
	h, p, ok2 := strings.Cut(hp, ":")
	n, err := strconv.Atoi(p)
	if !ok || !ok2 || err != nil || n < 1 || n > 65535 || h == "" || (proto != "tls" && proto != "ssh" && proto != "smtp") {
		return "", 0, "", bad("Name the endpoint as host:port/protocol, for example api.example.com:443/tls.")
	}
	return h, n, proto, nil
}

// Raise records a supplier's dispute, as the supplier (tx is the supplier
// principal's), with its clocks.
func Raise(ctx context.Context, tx *sql.Tx, supplier, user string, in Input, now time.Time) (string, error) {
	in.Finding, in.Reason = strings.TrimSpace(in.Finding), strings.TrimSpace(in.Reason)
	if _, ok := Subjects[in.Subject]; !ok {
		return "", bad("Choose what the dispute is about.")
	}
	if in.Finding == "" || len(in.Finding) > 500 {
		return "", bad("Name the finding you dispute, in at most 500 characters.")
	}
	if in.Reason == "" || len(in.Reason) > 4000 {
		return "", bad("Give your reason, in at most 4,000 characters.")
	}
	var endpoint any
	if in.Subject == "observation" || in.Endpoint != "" {
		h, p, proto, err := ParseEndpoint(in.Endpoint)
		if err != nil {
			return "", err
		}
		endpoint = fmt.Sprintf("%s:%d/%s", h, p, proto)
	}
	var art any
	if in.Artefact != "" {
		art = in.Artefact
	}
	start := Start(now)
	d := Dispute{Opened: start}
	ack, _, decide := d.Due()
	var id string
	err := tx.QueryRowContext(ctx, `INSERT INTO pqr.dispute (supplier_id, opened_by, subject, finding, endpoint, reason, artefact_id,
		opened_at, clock_start, ack_due, decide_due) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id::text`,
		supplier, user, in.Subject, in.Finding, endpoint, in.Reason, art, now, start, ack, decide).Scan(&id)
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.dispute_log (dispute_id, supplier_id, actor, state, note) VALUES ($1, $2, $3, 'open', $4)`,
		id, supplier, "user:"+user, "opened; clock from "+start.Format("Mon 2 Jan 15:04 MST")); err != nil {
		return "", err
	}
	return id, nil
}

// row is a dispute as the workflow needs it.
type row struct {
	Dispute
	supplier, subject, finding, endpoint string
}

func load(ctx context.Context, tx *sql.Tx, id string) (*row, error) {
	var r row
	var endpoint, outcome sql.NullString
	var acked, remeasured, decided sql.NullTime
	var state string
	err := tx.QueryRowContext(ctx, `SELECT id::text, supplier_id::text, subject, finding, endpoint, state, clock_start, acked_at, remeasured_at,
		decided_at, outcome FROM pqr.dispute WHERE id = $1 FOR UPDATE`, id).
		Scan(&r.ID, &r.supplier, &r.subject, &r.finding, &endpoint, &state, &r.Opened, &acked, &remeasured, &decided, &outcome)
	if err != nil {
		return nil, err
	}
	r.State, r.Observation, r.endpoint, r.Outcome = State(state), r.subject == "observation", endpoint.String, outcome.String
	r.Acked, r.Remeasured, r.Decided = acked.Time, remeasured.Time, decided.Time
	return &r, nil
}

// Act applies the signer's step (tx is the grader's): acknowledge, decide
// (with an outcome and reasons), correct (with what changes), or close. The
// workflow's rules refuse the rest; the table's checks hold them too. It
// returns the supplier.
func Act(ctx context.Context, tx *sql.Tx, id, by, action, outcome, text string, now time.Time) (string, error) {
	r, err := load(ctx, tx, id)
	if err != nil {
		return "", err
	}
	text = strings.TrimSpace(text)
	var to State
	switch action {
	case "acknowledge":
		to = Acknowledged
	case "decide":
		to = Decided
		if text == "" || len(text) > 4000 {
			return "", bad("Give the reasons for the decision.")
		}
	case "correct":
		to = Corrected
		if text == "" || len(text) > 2000 {
			return "", bad("Say what the correction changes.")
		}
	case "close":
		to = Closed
	default:
		return "", bad("Unknown action.")
	}
	if err := r.Move(to, now, outcome); err != nil {
		return "", bad("Not allowed: %v.", strings.TrimPrefix(err.Error(), "dispute "+id+": "))
	}
	var q string
	args := []any{id, by, now}
	note := action
	switch to {
	case Acknowledged:
		q = `UPDATE pqr.dispute SET state = 'acknowledged', acked_at = $3, acked_by = $2,
			remeasure_due = CASE WHEN subject = 'observation' THEN $3::timestamptz + interval '24 hours' END WHERE id = $1`
	case Decided:
		q = `UPDATE pqr.dispute SET state = 'decided', decided_at = $3, decided_by = $2, outcome = $4, decision = $5 WHERE id = $1`
		args = append(args, outcome, text)
		note = outcome + ": " + text
	case Corrected:
		q = `UPDATE pqr.dispute SET state = 'corrected', corrected_at = $3 WHERE id = $1 AND $2 <> ''`
		note = "corrected: " + text
		if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.correction (dispute_id, supplier_id, finding, description) VALUES ($1, $2, $3, $4)`,
			id, r.supplier, r.finding, text); err != nil {
			return "", err
		}
	case Closed:
		q = `UPDATE pqr.dispute SET state = 'closed', closed_at = $3 WHERE id = $1 AND $2 <> ''`
	}
	if _, err := tx.ExecContext(ctx, q, args...); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.dispute_log (dispute_id, supplier_id, actor, state, note) VALUES ($1, $2, $3, $4, $5)`,
		id, r.supplier, "signer:"+by, string(to), truncate(note, 4000)); err != nil {
		return "", err
	}
	return r.supplier, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// ---------------------------------------------------------------- the worker's side

// Job kinds.
const (
	KindRemeasure = "dispute_remeasure" // after acknowledgement of an observation
	KindNotice    = "dispute_notice"    // after a correction: re-score and tell the buyers
	KindLate      = "dispute_late"      // hourly: clocks that ran out
	KindWebhook   = "dispute_webhook"   // dispute.updated to the buyers' systems
)

// Args name a dispute.
type Args struct {
	Dispute string `json:"dispute"`
}

// Mailer sends one email.
type Mailer interface {
	Send(ctx context.Context, to string, e report.Email, tags map[string]string) (string, error)
}

// Jobs runs the clocks: re-measurement within 24 hours of acknowledgement,
// the correction's notices, and alerts on late clocks.
type Jobs struct {
	DB      *sql.DB
	Mail    Mailer
	Records func(ctx context.Context, key string) ([]byte, error) // the results bucket's records/
	BaseURL string
	Alerts  string // where late clocks are mailed; empty: logged only
	Rescore func(ctx context.Context, tx *sql.Tx, supplier string) error
	Now     func() time.Time
	Log     *slog.Logger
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

// Register adds the job kinds.
func (j *Jobs) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindRemeasure] = jobq.Kind{Handler: j.remeasure, Timeout: 2 * time.Minute, MaxAttempts: 20}
	q.Kinds[KindNotice] = jobq.Kind{Handler: j.notice, Timeout: 5 * time.Minute}
	q.Kinds[KindLate] = jobq.Kind{Handler: j.late, Timeout: 2 * time.Minute}
	q.Kinds[KindWebhook] = jobq.Kind{Handler: j.webhook, Timeout: time.Minute}
}

// Updated queues dispute.updated for a dispute's new state, for every buyer
// with the supplier on its list.
func Updated(ctx context.Context, q store.Querier, dispute, state string) error {
	_, err := jobq.Insert(ctx, q, KindWebhook, dispute+":"+state, Args{dispute}, time.Time{})
	return err
}

// UpdatedEvent is dispute.updated's data: what every buyer with the
// supplier on its list may see of the dispute.
type UpdatedEvent struct {
	Dispute  string `json:"dispute"`
	Supplier string `json:"supplier"`
	Subject  string `json:"subject"`
	State    string `json:"state"`
	Finding  string `json:"finding"`
	Endpoint string `json:"endpoint,omitempty"`
	Outcome  string `json:"outcome,omitempty"`
	URL      string `json:"url"`
}

func (j *Jobs) webhook(ctx context.Context, _ *sql.Tx, job jobq.Job) error {
	id, err := args(job)
	if err != nil {
		return err
	}
	return tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var e UpdatedEvent
		err := tx.QueryRowContext(ctx, `SELECT id::text, supplier_id::text, subject, state, finding, coalesce(endpoint, ''), coalesce(outcome, '')
			FROM pqr.dispute WHERE id = $1`, id).Scan(&e.Dispute, &e.Supplier, &e.Subject, &e.State, &e.Finding, &e.Endpoint, &e.Outcome)
		if errors.Is(err, sql.ErrNoRows) {
			return jobq.Permanent(fmt.Errorf("dispute %s: not found", id))
		}
		if err != nil {
			return err
		}
		e.URL = strings.TrimSuffix(j.BaseURL, "/") + "/app/suppliers/" + e.Supplier
		return webhook.PublishSupplier(ctx, tx, e.Supplier, webhook.DisputeUpdated, e, j.now())
	})
}

// Schedule queues this hour's lateness check.
func (j *Jobs) Schedule(ctx context.Context) error {
	h := j.now().UTC().Truncate(time.Hour)
	_, err := jobq.Insert(ctx, j.DB, KindLate, h.Format(time.RFC3339), struct{}{}, h.Add(7*time.Minute))
	return err
}

// Enqueue queues a dispute's follow-up job.
func Enqueue(ctx context.Context, db *sql.DB, kind, dispute string) error {
	_, err := jobq.Insert(ctx, db, kind, dispute, Args{dispute}, time.Time{})
	return err
}

func args(job jobq.Job) (string, error) {
	var a Args
	if err := json.Unmarshal(job.Args, &a); err != nil || a.Dispute == "" {
		return "", jobq.Permanent(errors.New("dispute: bad arguments"))
	}
	return a.Dispute, nil
}

// Measurement is one region's re-measurement, as the supplier sees it.
type Measurement struct {
	Region  string    `json:"region"`
	At      time.Time `json:"at"`
	Outcome string    `json:"outcome"`
	Class   string    `json:"class,omitempty"`
	Summary string    `json:"summary"`
	Record  string    `json:"record,omitempty"` // SHA-256 of the handshake record
	Body    string    `json:"body,omitempty"`   // the record itself, base64, for the supplier to check
}

// Remeasurement is what the dispute keeps.
type Remeasurement struct {
	Endpoint     string        `json:"endpoint"`
	Requested    time.Time     `json:"requested"`
	Measurements []Measurement `json:"measurements,omitempty"`
	Note         string        `json:"note,omitempty"`
}

// MinRegions is how many regions a re-measurement waits for.
const MinRegions = 2

// remeasure asks every region to probe the endpoint again (TLS keeps the
// handshake record), waits for two to answer, stores what they saw with the
// records, moves the dispute to re-measured and tells the supplier.
func (j *Jobs) remeasure(ctx context.Context, _ *sql.Tx, job jobq.Job) error {
	id, err := args(job)
	if err != nil {
		return err
	}
	now := j.now()
	var done bool
	var supplier string
	var rm Remeasurement
	var due time.Time
	var acked time.Time
	err = tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		r, err := load(ctx, tx, id)
		if err != nil {
			return err
		}
		if r.State != Acknowledged || !r.Observation {
			done = true
			return nil
		}
		supplier, acked, due = r.supplier, r.Acked, r.Acked.Add(24*time.Hour)
		var raw []byte
		if err := tx.QueryRowContext(ctx, `SELECT remeasure_result FROM pqr.dispute WHERE id = $1`, id).Scan(&raw); err != nil {
			return err
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &rm); err != nil {
				return err
			}
		}
		host, port, proto, err := ParseEndpoint(r.endpoint)
		if err != nil {
			return err
		}
		if rm.Requested.IsZero() {
			rm = Remeasurement{Endpoint: r.endpoint, Requested: now}
			if _, err := monitor.Reprobe(ctx, tx, host, port, proto, now); errors.Is(err, sql.ErrNoRows) {
				rm.Note = "the endpoint is not monitored, so no region could probe it again"
			} else if err != nil {
				return err
			}
			b, _ := json.Marshal(rm)
			if _, err := tx.ExecContext(ctx, `UPDATE pqr.dispute SET remeasure_result = $2 WHERE id = $1`, id, b); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO pqr.dispute_log (dispute_id, supplier_id, actor, state, note) VALUES ($1, $2, 'system', 'acknowledged', $3)`,
				id, supplier, "re-measurement requested from every region")
			return err
		}
		rs, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (o.region) o.region, o.at, o.outcome, coalesce(o.class, ''), o.detail->>'summary',
			coalesce(o.detail->'facts'->>'record', '')
			FROM pqr.observation o JOIN pqr.target t ON t.id = o.target_id
			WHERE t.host = $1 AND t.port = $2 AND t.protocol = $3 AND o.probe = $4 AND o.at >= $5
			ORDER BY o.region, o.at DESC`, host, port, proto, monitor.ClassProbe(proto), rm.Requested.Add(-time.Minute))
		if err != nil {
			return err
		}
		defer rs.Close()
		rm.Measurements = nil
		for rs.Next() {
			var m Measurement
			if err := rs.Scan(&m.Region, &m.At, &m.Outcome, &m.Class, &m.Summary, &m.Record); err != nil {
				return err
			}
			rm.Measurements = append(rm.Measurements, m)
		}
		return rs.Err()
	})
	if err != nil || done {
		return err
	}
	if len(rm.Measurements) < MinRegions && rm.Note == "" && now.Before(due) {
		return jobq.Snooze(10 * time.Minute) // the probes report within minutes
	}
	if len(rm.Measurements) == 0 && rm.Note == "" {
		j.log().Warn("dispute re-measurement has no observation yet; still waiting", "dispute", id)
		return jobq.Snooze(30 * time.Minute)
	}
	for i := range rm.Measurements {
		m := &rm.Measurements[i]
		if m.Record == "" || j.Records == nil {
			continue
		}
		b, err := j.Records(ctx, record.Key(record.KindR1, m.Record))
		if err != nil {
			return err
		}
		if _, err := record.Decode(b, m.Record); err != nil {
			return jobq.Permanent(fmt.Errorf("dispute %s: record %s: %w", id, m.Record, err))
		}
		m.Body = base64.StdEncoding.EncodeToString(b)
	}
	if len(rm.Measurements) < MinRegions && rm.Note == "" {
		rm.Note = fmt.Sprintf("%d region(s) answered within 24 hours", len(rm.Measurements))
	}
	b, _ := json.Marshal(rm)
	err = tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE pqr.dispute SET state = 'remeasured', remeasured_at = $2, remeasure_result = $3
			WHERE id = $1 AND state = 'acknowledged'`, id, now, b)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO pqr.dispute_log (dispute_id, supplier_id, actor, state, note) VALUES ($1, $2, 'system', 'remeasured', $3)`,
			id, supplier, fmt.Sprintf("re-measured from %d region(s)%s", len(rm.Measurements), map[bool]string{true: "; " + rm.Note, false: ""}[rm.Note != ""]))
		if err != nil {
			return err
		}
		return Updated(ctx, tx, id, "remeasured")
	})
	if err != nil {
		return err
	}
	if now.After(due) {
		j.log().Warn("dispute re-measured late", "dispute", id, "acked", acked)
	}
	return j.mailSupplier(ctx, supplier, id, RemeasuredEmail(rm, j.BaseURL, id))
}

func (j *Jobs) mailSupplier(ctx context.Context, supplier, id string, e report.Email) error {
	if j.Mail == nil {
		return nil
	}
	var to []string
	err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT email FROM pqr.supplier_contact_emails($1)`, supplier)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var e string
			if err := rs.Scan(&e); err != nil {
				return err
			}
			to = append(to, e)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	for _, addr := range to {
		if _, err := j.Mail.Send(ctx, addr, e, map[string]string{"kind": "dispute", "dispute": id}); err != nil {
			return err
		}
	}
	return nil
}

// RemeasuredEmail tells the supplier what the re-measurement saw.
func RemeasuredEmail(rm Remeasurement, baseURL, id string) report.Email {
	var b strings.Builder
	fmt.Fprintf(&b, "We probed %s again for your dispute.\n\n", rm.Endpoint)
	for _, m := range rm.Measurements {
		fmt.Fprintf(&b, "  %s, %s: %s\n", m.Region, m.At.UTC().Format("2 Jan 15:04 UTC"), m.Summary)
	}
	if rm.Note != "" {
		fmt.Fprintf(&b, "\n%s.\n", rm.Note)
	}
	b.WriteString("\nWhere a handshake was recorded, your server's own signature over it is on the dispute's page, with the\nrecord to download and check. A person decides the dispute within ten business days of its opening.\n\n")
	fmt.Fprintf(&b, "The dispute: %s/portal/disputes/%s\n", strings.TrimSuffix(baseURL, "/"), id)
	return report.Email{Subject: "Your dispute: we re-measured " + rm.Endpoint, Text: b.String()}
}

// notice re-scores the supplier and tells every buyer user (owners and
// analysts) whose list holds it that a finding was corrected.
func (j *Jobs) notice(ctx context.Context, _ *sql.Tx, job jobq.Job) error {
	id, err := args(job)
	if err != nil {
		return err
	}
	var supplier, name, finding, desc string
	var notified sql.NullTime
	type rcpt struct{ tenant, email string }
	var to []rcpt
	err = tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT c.supplier_id::text, s.name, c.finding, c.description, c.notified_at
			FROM pqr.correction c JOIN pqr.supplier s ON s.id = c.supplier_id WHERE c.dispute_id = $1`, id).
			Scan(&supplier, &name, &finding, &desc, &notified); err != nil {
			return err
		}
		if notified.Valid {
			return nil
		}
		if j.Rescore != nil {
			if err := j.Rescore(ctx, tx, supplier); err != nil {
				return err
			}
		}
		rs, err := tx.QueryContext(ctx, `SELECT tenant_id::text, email FROM pqr.correction_recipients($1)`, supplier)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var r rcpt
			if err := rs.Scan(&r.tenant, &r.email); err != nil {
				return err
			}
			to = append(to, r)
		}
		return rs.Err()
	})
	if errors.Is(err, sql.ErrNoRows) {
		return jobq.Permanent(fmt.Errorf("dispute %s has no correction", id))
	}
	if err != nil || notified.Valid {
		return err
	}
	if j.Mail != nil {
		e := CorrectionEmail(name, finding, desc, supplier, j.BaseURL)
		for _, r := range to {
			if _, err := j.Mail.Send(ctx, r.email, e, map[string]string{"kind": "correction", "dispute": id, "tenant": r.tenant}); err != nil {
				return err
			}
		}
	}
	return tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE pqr.correction SET notified_at = now() WHERE dispute_id = $1 AND notified_at IS NULL`, id)
		return err
	})
}

// CorrectionEmail is the notice to a buyer that saw the finding.
func CorrectionEmail(supplier, finding, desc, supplierID, baseURL string) report.Email {
	return report.Email{
		Subject: "Correction to a finding about " + supplier,
		Text: fmt.Sprintf(`%s disputed a finding in its rating, and the dispute was upheld.

The finding: %s

What changes: %s

The supplier's ratings have been recomputed. The supplier's page shows the correction:
%s/app/suppliers/%s
`, supplier, finding, desc, strings.TrimSuffix(baseURL, "/"), supplierID),
	}
}

// late finds clocks that have run out, logs each once on the dispute, and
// alerts.
func (j *Jobs) late(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
	now := j.now()
	type item struct {
		r     row
		clock string
	}
	var found []item
	err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT id::text FROM pqr.dispute WHERE state NOT IN ('corrected', 'closed') ORDER BY opened_at`)
		if err != nil {
			return err
		}
		var ids []string
		for rs.Next() {
			var id string
			if err := rs.Scan(&id); err != nil {
				rs.Close()
				return err
			}
			ids = append(ids, id)
		}
		rs.Close()
		for _, id := range ids {
			r, err := load(ctx, tx, id)
			if err != nil {
				return err
			}
			for _, clock := range r.Late(now) {
				var seen bool
				if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pqr.dispute_log WHERE dispute_id = $1 AND note = $2)`,
					id, "late: "+clock).Scan(&seen); err != nil {
					return err
				}
				if seen {
					continue
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.dispute_log (dispute_id, supplier_id, actor, state, note) VALUES ($1, $2, 'system', $3, $4)`,
					id, r.supplier, string(r.State), "late: "+clock); err != nil {
					return err
				}
				found = append(found, item{*r, clock})
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, f := range found {
		j.log().Error("dispute clock ran out", "dispute", f.r.ID, "clock", f.clock)
		if j.Mail != nil && j.Alerts != "" {
			if _, err := j.Mail.Send(ctx, j.Alerts, report.Email{Subject: "Dispute " + f.r.ID[:8] + ": the " + f.clock + " clock ran out",
				Text: fmt.Sprintf("Dispute %s (%s) is %s; its %s is late.\n\n%s/staff/disputes/%s\n", f.r.ID, f.r.subject, f.r.State, f.clock,
					strings.TrimSuffix(j.BaseURL, "/"), f.r.ID)}, map[string]string{"kind": "dispute-late"}); err != nil {
				return err
			}
		}
	}
	return nil
}
