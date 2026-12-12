package evidence

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/convert"
	"github.com/paymanprime/rating_pqc/discovery"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/tenancy"
	"github.com/paymanprime/rating_pqc/verify/e3"
)

// Job kinds.
const (
	KindCampaignTick     = "campaign_tick"     // every minute: find campaigns due to send or remind
	KindCampaignMail     = "campaign_mail"     // send one campaign's mail, for one tenant
	KindDiscoverSupplier = "supplier_discover" // discovery for an imported supplier
	KindConverted        = "artefact_converted"
	KindMailEvent        = "mail_event"
)

// Object keys and the sandbox's report are package convert's: the sandbox
// builds them without the database code.
var (
	QuarantineKey = convert.QuarantineKey
	PageKey       = convert.PageKey
	TextKey       = convert.TextKey
)

// Mailer sends one email and returns the provider's message id.
type Mailer interface {
	Send(ctx context.Context, to string, e report.Email, tags map[string]string) (string, error)
}

// Discover finds a supplier's endpoints: discovery.Discoverer in production.
type Discover interface {
	Discover(ctx context.Context, l discovery.Line, mode string) (discovery.Outcome, error)
}

// Deps is the worker's evidence side.
type Deps struct {
	DB       *sql.DB // as pqr_app
	Mail     Mailer
	TokenKey []byte
	BaseURL  string
	Discover Discover
	// CTBudget caps the whole-domain certificate searches per hour that
	// imports may bring the shared count to: half the plan's, so free checks
	// keep the rest. Zero leaves it unchecked (tests).
	CTBudget int
	Now      func() time.Time
	Log      *slog.Logger
}

func (d *Deps) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *Deps) log() *slog.Logger {
	if d.Log != nil {
		return d.Log
	}
	return slog.Default()
}

// Register adds the evidence jobs to a queue.
func (d *Deps) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindCampaignTick] = jobq.Kind{Handler: d.campaignTick, Timeout: time.Minute, MaxAttempts: 2}
	q.Kinds[KindCampaignMail] = jobq.Kind{Handler: d.campaignMail, Timeout: time.Minute, MaxAttempts: 6}
	q.Kinds[KindDiscoverSupplier] = jobq.Kind{Handler: d.discoverSupplier, Timeout: 10 * time.Minute}
	q.Kinds[KindConverted] = jobq.Kind{Handler: d.converted, Timeout: time.Minute}
	q.Kinds[KindMailEvent] = jobq.Kind{Handler: d.mailEvent, Timeout: time.Minute}
}

// ScheduleCampaigns queues this minute's campaign check.
func (d *Deps) ScheduleCampaigns(ctx context.Context) error {
	_, err := jobq.Insert(ctx, d.DB, KindCampaignTick, d.now().UTC().Truncate(time.Minute).Format(time.RFC3339), struct{}{}, time.Time{})
	return err
}

type campaignArgs struct {
	Campaign string `json:"campaign"`
	Tenant   string `json:"tenant"`
	Kind     string `json:"kind"` // send, remind-7, remind-14
}

// campaignTick finds what is due across tenants (the service's one
// cross-tenant read) and queues one job per campaign, which then acts for
// its own tenant alone.
func (d *Deps) campaignTick(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	if err := tenancy.Set(ctx, tx, tenancy.ServicePrincipal); err != nil {
		return err
	}
	rs, err := tx.QueryContext(ctx, `SELECT campaign_id::text, tenant_id::text, kind FROM pqr.due_campaigns($1)`, d.now())
	if err != nil {
		return err
	}
	var due []campaignArgs
	for rs.Next() {
		var a campaignArgs
		if err := rs.Scan(&a.Campaign, &a.Tenant, &a.Kind); err != nil {
			rs.Close()
			return err
		}
		due = append(due, a)
	}
	rs.Close()
	for _, a := range due {
		if _, err := jobq.Insert(ctx, tx, KindCampaignMail, a.Campaign+":"+a.Kind, a, time.Time{}); err != nil {
			return err
		}
	}
	return nil
}

// CampaignToken is the HMAC that makes a campaign link (web/app checks it).
func CampaignToken(key []byte, campaignID string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("campaign:" + campaignID))
	return campaignID + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

// CampaignEmail is the request, or a reminder, as the supplier's contact
// receives it: in the buyer's name, with a link that leads to sign-in.
func CampaignEmail(kind, from, supplier, link string, items int, due time.Time) report.Email {
	subject := fmt.Sprintf("%s asks %s for post-quantum readiness evidence", from, supplier)
	ask := fmt.Sprintf("%s to answer %d questions about its post-quantum cryptography, by %s", supplier, items, due.UTC().Format("2 January 2006"))
	lead := fmt.Sprintf("%s has asked %s.", from, ask)
	switch kind {
	case "remind-7":
		subject = "Reminder: " + subject
		lead = fmt.Sprintf("A week ago, %s asked %s. We have not had the answers yet.", from, ask)
	case "remind-14":
		subject = "Second reminder: " + subject
		lead = fmt.Sprintf("Two weeks ago, %s asked %s. We have not had the answers yet.", from, ask)
	}
	return report.Email{Subject: subject, Text: fmt.Sprintf(`%s

Open the request here; we will email you a sign-in link:

%s

You answer once. If other customers ask you the same questions, you can release the same answers to them. Your answers and uploads are confidential: you choose which customers may see them, and you can revoke that at any time.

Where we have already measured something on your public endpoints, the question shows it and asks you to confirm or correct it.
`, lead, link)}
}

func (d *Deps) campaignMail(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	var a campaignArgs
	if err := json.Unmarshal(j.Args, &a); err != nil {
		return jobq.Permanent(err)
	}
	if err := tenancy.Set(ctx, tx, tenancy.ForTenant(a.Tenant)); err != nil {
		return jobq.Permanent(err)
	}
	var email, from, supplier string
	var due time.Time
	var sent, cancelled, submitted, bounced sql.NullTime
	var items int
	err := tx.QueryRowContext(ctx, `SELECT c.contact_email, c.from_name, s.name, c.due_at, c.sent_at, c.cancelled_at, c.submitted_at, c.bounced_at,
		(SELECT count(*) FROM pqr.campaign_item i WHERE i.campaign_id = c.id)
		FROM pqr.campaign c JOIN pqr.supplier s ON s.id = c.supplier_id WHERE c.id = $1 FOR UPDATE OF c`, a.Campaign).
		Scan(&email, &from, &supplier, &due, &sent, &cancelled, &submitted, &bounced, &items)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // deleted
	}
	if err != nil {
		return err
	}
	if cancelled.Valid || bounced.Valid || (a.Kind != "send" && (submitted.Valid || !sent.Valid)) || (a.Kind == "send" && sent.Valid) {
		return nil // nothing to do any more
	}
	link := d.BaseURL + "/portal/start/" + CampaignToken(d.TokenKey, a.Campaign)
	id, err := d.Mail.Send(ctx, email, CampaignEmail(a.Kind, from, supplier, link, items, due),
		map[string]string{"kind": "campaign", "campaign": a.Campaign})
	if err != nil {
		return err
	}
	col := map[string]string{"send": "sent_at", "remind-7": "reminded_7_at", "remind-14": "reminded_14_at"}[a.Kind]
	if col == "" {
		return jobq.Permanent(fmt.Errorf("campaign mail kind %q", a.Kind))
	}
	q := `UPDATE pqr.campaign SET ` + col + ` = now() WHERE id = $1`
	if a.Kind == "send" {
		q = `UPDATE pqr.campaign SET sent_at = now(), message_id = $2 WHERE id = $1`
		_, err = tx.ExecContext(ctx, q, a.Campaign, id)
	} else {
		_, err = tx.ExecContext(ctx, q, a.Campaign)
	}
	if err != nil {
		return err
	}
	return tenancy.Audit(ctx, tx, tenancy.ForTenant(a.Tenant), "campaign."+a.Kind, "campaign:"+a.Campaign, "to "+email)
}

// ---------------------------------------------------------------- discovery

// DiscoverArgs names an imported supplier for one tenant.
type DiscoverArgs struct {
	Tenant   string `json:"tenant"`
	Supplier string `json:"supplier"`
}

// discoverSupplier runs Stage 1's discovery for a supplier's domain and
// records what it finds as discovered endpoints (public facts, tenant_id
// NULL), each with its attribution class and the evidence for V2.
func (d *Deps) discoverSupplier(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	var a DiscoverArgs
	if err := json.Unmarshal(j.Args, &a); err != nil {
		return jobq.Permanent(err)
	}
	if err := tenancy.Set(ctx, tx, tenancy.ForTenant(a.Tenant)); err != nil {
		return jobq.Permanent(err)
	}
	var domain string
	if err := tx.QueryRowContext(ctx, `SELECT domain FROM pqr.supplier WHERE id = $1`, a.Supplier).Scan(&domain); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil // removed from the list since
		}
		return err
	}
	if d.Discover == nil {
		return nil
	}
	reserved := false
	if d.CTBudget > 0 {
		cached, err := discovery.IsCached(ctx, tx, domain)
		if err != nil {
			return err
		}
		if !cached {
			ok, err := discovery.Reserve(ctx, tx, discovery.BudgetWhole, discovery.PagesPerDomain, d.CTBudget)
			if err != nil {
				return err
			}
			if !ok {
				// The hour's share is spent: try again early next hour, spread out.
				next := d.now().Truncate(time.Hour).Add(time.Hour + time.Duration(j.ID%600)*time.Second)
				return jobq.Snooze(next.Sub(d.now()))
			}
			reserved = true
		}
	}
	out, err := d.Discover.Discover(ctx, discovery.Line{Name: domain, Kind: "domain", Domain: domain}, discovery.ModeWhole)
	if err != nil {
		return err
	}
	if reserved {
		if err := discovery.Adjust(ctx, tx, discovery.BudgetWhole, out.WholePages-discovery.PagesPerDomain); err != nil {
			return err
		}
	}
	for _, e := range out.Endpoints {
		if e.OptedOut {
			continue
		}
		class, ev := AttributionClass(domain, e)
		evb, _ := json.Marshal(ev)
		if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.endpoint (supplier_id, tenant_id, host, port, protocol, role, source, attribution, edge, evidence)
			VALUES ($1, NULL, $2, 443, 'tls', $3, 'discovered', $4, $5, $6) ON CONFLICT DO NOTHING`,
			a.Supplier, e.Host, RoleFor(e.Host, "tls"), class, e.InCDN || e.Edge != "", evb); err != nil {
			return err
		}
	}
	return nil
}

// Evidence is what an attribution rests on, shown on the V2 labelling sheet.
type Evidence struct {
	Host   string   `json:"host"`
	Domain string   `json:"domain"`
	Source string   `json:"source"` // ct, typed, fastpath
	CNAMEs []string `json:"cnames,omitempty"`
	Addrs  []string `json:"addrs,omitempty"`
	Edge   string   `json:"edge,omitempty"`
	// The names on the host's newest logged certificate, if discovery found one.
	CertNames []string `json:"cert_names,omitempty"`
	Reasons   string   `json:"reasons"`
}

// AttributionClass applies the 5 December plan's rules: a host under the
// supplier's registrable domain that it serves itself is "own" (a_e 0.9); one
// reached through an alias the supplier controls to someone else's host is
// "alias" (0.7); anything inferred otherwise, such as from a shared
// certificate, is "shared" (0.5). V2 measures each class's precision.
func AttributionClass(domain string, e discovery.Endpoint) (string, Evidence) {
	ev := Evidence{Host: e.Host, Domain: domain, Source: e.Source, CNAMEs: e.CNAMEs, Edge: e.Edge, CertNames: e.CertNames}
	for _, a := range e.V4 {
		ev.Addrs = append(ev.Addrs, a.String())
	}
	under := e.Host == domain || strings.HasSuffix(e.Host, "."+domain)
	if !under {
		ev.Reasons = "not under " + domain + ": inferred from a certificate"
		return "shared", ev
	}
	for _, cn := range e.CNAMEs {
		t := strings.TrimSuffix(cn, ".")
		if t != domain && !strings.HasSuffix(t, "."+domain) {
			ev.Reasons = "an alias under " + domain + " leads to " + t
			return "alias", ev
		}
	}
	ev.Reasons = "under " + domain + ", answered without leaving it"
	return "own", ev
}

// ---------------------------------------------------------------- conversion and mail events

// KindAgentExtract is agent.KindExtract, named here because the agent
// package imports this one.
const KindAgentExtract = "agent_extract"

// Converted is the sandbox's report on one upload.
type Converted = convert.Report

func (d *Deps) converted(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	var c Converted
	if err := json.Unmarshal(j.Args, &c); err != nil {
		return jobq.Permanent(err)
	}
	if err := tenancy.Set(ctx, tx, tenancy.ServicePrincipal); err != nil {
		return err
	}
	var sup sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT pqr.artefact_converted($1, $2, $3, $4, $5, $6, $7)::text`,
		c.Artefact, c.State, c.SHA256, c.Size, c.Type, c.Pages, nullable(c.Error)).Scan(&sup)
	if err != nil {
		return jobq.Permanent(err)
	}
	if !sup.Valid {
		d.log().Warn("conversion result for an unknown or finished artefact", "artefact", c.Artefact)
		return nil
	}
	// A document already attached to a submitted answer goes to the
	// extraction agent now that its text exists (Stage 4).
	if c.State == convert.Converted && c.Pages > 0 {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pqr.answer WHERE artefact_id = $1 AND status = 'submitted'`, c.Artefact).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			if _, err := jobq.Insert(ctx, tx, KindAgentExtract, c.Artefact+":converted", map[string]string{"artefact": c.Artefact}, time.Time{}); err != nil {
				return err
			}
		}
	}
	// A text or JSON upload already attached to a submitted answer goes to
	// its verifier now that it can be read (Stage 4, E3).
	if c.State == convert.Converted && (c.Type == convert.JSON || c.Type == convert.Text) {
		rs, err := tx.QueryContext(ctx, `SELECT id::text, question_id FROM pqr.answer WHERE artefact_id = $1 AND status = 'submitted'`, c.Artefact)
		if err != nil {
			return err
		}
		var ids []string
		for rs.Next() {
			var id, q string
			if err := rs.Scan(&id, &q); err != nil {
				rs.Close()
				return err
			}
			if _, ok := e3.Verifiers[q]; ok {
				ids = append(ids, id)
			}
		}
		rs.Close()
		for _, id := range ids {
			if err := e3.Enqueue(ctx, tx, id, "artefact:"+c.Artefact); err != nil {
				return err
			}
		}
	}
	return nil
}

// MailEvent is a bounce or complaint, by provider message id.
type MailEvent struct {
	MessageID string `json:"message_id"`
	Kind      string `json:"kind"` // bounce, complaint
}

// ParseSESEvent reads an SES event (as delivered through SNS to SQS, or
// directly) and returns a bounce or complaint, or ok false for anything else.
func ParseSESEvent(body []byte) (MailEvent, bool) {
	var env struct {
		Message string `json:"Message"`
	}
	if json.Unmarshal(body, &env) == nil && env.Message != "" {
		body = []byte(env.Message)
	}
	var ev struct {
		EventType        string `json:"eventType"`
		NotificationType string `json:"notificationType"`
		Bounce           struct {
			BounceType string `json:"bounceType"`
		} `json:"bounce"`
		Mail struct {
			MessageID string `json:"messageId"`
		} `json:"mail"`
	}
	if json.Unmarshal(body, &ev) != nil || ev.Mail.MessageID == "" {
		return MailEvent{}, false
	}
	t := ev.EventType
	if t == "" {
		t = ev.NotificationType
	}
	switch t {
	case "Bounce":
		if ev.Bounce.BounceType == "Transient" {
			return MailEvent{}, false // a full mailbox: SES retries
		}
		return MailEvent{ev.Mail.MessageID, "bounce"}, true
	case "Complaint":
		return MailEvent{ev.Mail.MessageID, "complaint"}, true
	}
	return MailEvent{}, false
}

// EnqueueMailEvent records an event for the worker.
func (d *Deps) EnqueueMailEvent(ctx context.Context, e MailEvent) error {
	_, err := jobq.Insert(ctx, d.DB, KindMailEvent, e.Kind+":"+e.MessageID, e, time.Time{})
	return err
}

func (d *Deps) mailEvent(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	var e MailEvent
	if err := json.Unmarshal(j.Args, &e); err != nil {
		return jobq.Permanent(err)
	}
	if err := tenancy.Set(ctx, tx, tenancy.ServicePrincipal); err != nil {
		return err
	}
	var cid sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT pqr.campaign_mail_event($1, $2)::text`, e.MessageID, e.Kind).Scan(&cid); err != nil {
		return err
	}
	if cid.Valid {
		d.log().Info("campaign mail event", "campaign", cid.String, "kind", e.Kind)
	}
	return nil
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
