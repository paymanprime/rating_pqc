// Package appenv builds the free check's dependencies from the environment,
// for the web, worker and admin commands. Every variable is documented in
// docs/stage1/configuration.md.
package appenv

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/discovery"
	"github.com/paymanprime/rating_pqc/discovery/dnsq"
	"github.com/paymanprime/rating_pqc/freecheck"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/lab"
	"github.com/paymanprime/rating_pqc/pki/ccadb"
	"github.com/paymanprime/rating_pqc/pki/cdnranges"
	"github.com/paymanprime/rating_pqc/pki/ctsearch"
	"github.com/paymanprime/rating_pqc/pki/rootstore"
	"github.com/paymanprime/rating_pqc/probe/denylist"
	"github.com/paymanprime/rating_pqc/probe/guard"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/refdata"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/store"
)

// Get reads a variable, trimmed.
func Get(k string) string { return strings.TrimSpace(os.Getenv(k)) }

// Require returns the variables or an error naming the missing ones.
func Require(ks ...string) error {
	var missing []string
	for _, k := range ks {
		if Get(k) == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("not set: %s", strings.Join(missing, ", "))
	}
	return nil
}

// Secrets are the application's secrets, one JSON object in Secrets Manager.
type Secrets struct {
	TokenKey    []byte `json:"token_key"` // base64; HMAC key for status and report tokens
	CSRFKey     []byte `json:"csrf_key"`  // base64
	Turnstile   string `json:"turnstile_secret"`
	CertSpotter string `json:"certspotter_api_key"`
	WorkOS      string `json:"workos_api_key,omitempty"` // Stage 4: single sign-on through the broker
	Stripe      string `json:"stripe_api_key,omitempty"` // Stage 6: the data API's metering (a restricted key: meter events, meter summaries)
}

// LoadSecrets reads PQR_APP_SECRET_ID (Secrets Manager) or, for local
// development, PQR_APP_SECRETS (the JSON itself).
func LoadSecrets(ctx context.Context, c *awsapi.Client) (Secrets, error) {
	var raw string
	if id := Get("PQR_APP_SECRET_ID"); id != "" {
		var err error
		if raw, err = c.GetSecretString(ctx, id); err != nil {
			return Secrets{}, err
		}
	} else {
		raw = os.Getenv("PQR_APP_SECRETS")
	}
	var s Secrets
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return s, fmt.Errorf("application secrets: %w", err)
	}
	if len(s.TokenKey) < 32 || len(s.CSRFKey) < 32 {
		return s, errors.New("application secrets: token_key and csrf_key must be at least 32 bytes")
	}
	return s, nil
}

// DSN builds the database connection string: PQR_DATABASE_URL as given, or
// from the RDS-managed secret PQR_DB_SECRET_ID ({"username","password"})
// with PQR_DB_HOST and PQR_DB_NAME, verifying the server's certificate
// against PQR_DB_SSLROOTCERT.
func DSN(ctx context.Context, c *awsapi.Client) (string, error) {
	if u := Get("PQR_DATABASE_URL"); u != "" {
		return u, nil
	}
	var cred struct{ Username, Password string }
	if Get("PQR_DB_USER") != "" && os.Getenv("PQR_DB_PASSWORD") != "" {
		// Stage 3: ECS injects the credentials from Secrets Manager through the
		// execution role, so the task role never reads a database secret. Web
		// and worker get pqr_app's; only the migrate container gets the master's.
		if err := Require("PQR_DB_HOST", "PQR_DB_NAME"); err != nil {
			return "", err
		}
		cred.Username, cred.Password = Get("PQR_DB_USER"), os.Getenv("PQR_DB_PASSWORD")
	} else {
		if err := Require("PQR_DB_SECRET_ID", "PQR_DB_HOST", "PQR_DB_NAME"); err != nil {
			return "", err
		}
		raw, err := c.GetSecretString(ctx, Get("PQR_DB_SECRET_ID"))
		if err != nil {
			return "", err
		}
		if err := json.Unmarshal([]byte(raw), &cred); err != nil {
			return "", err
		}
	}
	return dsnFor(cred.Username, cred.Password), nil
}

func dsnFor(user, password string) string {
	q := url.Values{"sslmode": {"verify-full"}}
	if root := Get("PQR_DB_SSLROOTCERT"); root != "" {
		q.Set("sslrootcert", root)
	} else {
		q.Set("sslmode", "require")
	}
	u := url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: Get("PQR_DB_HOST") + ":5432", Path: "/" + Get("PQR_DB_NAME"), RawQuery: q.Encode()}
	return u.String()
}

// GraderDSN is the connection for the signer's grading queue: as pqr_grader,
// whose credentials ECS injects into the web service as PQR_DB_GRADER_USER
// and PQR_DB_GRADER_PASSWORD, or PQR_GRADER_DATABASE_URL locally. Empty when
// neither is set: the staff routes are then off.
func GraderDSN() (string, error) {
	if u := Get("PQR_GRADER_DATABASE_URL"); u != "" {
		return u, nil
	}
	if Get("PQR_DB_GRADER_USER") == "" {
		return "", nil
	}
	if err := Require("PQR_DB_GRADER_PASSWORD", "PQR_DB_HOST", "PQR_DB_NAME"); err != nil {
		return "", err
	}
	return dsnFor(Get("PQR_DB_GRADER_USER"), os.Getenv("PQR_DB_GRADER_PASSWORD")), nil
}

// AppRoleDSN is the connection as pqr_app, for admin tools that must see what
// the worker sees under row security (V2 and V4). The admin task holds the
// role's password because "admin migrate" sets it (PQR_DB_APP_PASSWORD); the
// master user it otherwise connects as passes every policy as a member of
// pqr_owner. PQR_APP_DATABASE_URL overrides it locally.
func AppRoleDSN() (string, error) {
	if u := Get("PQR_APP_DATABASE_URL"); u != "" {
		return u, nil
	}
	if err := Require("PQR_DB_APP_PASSWORD", "PQR_DB_HOST", "PQR_DB_NAME"); err != nil {
		return "", err
	}
	return dsnFor("pqr_app", os.Getenv("PQR_DB_APP_PASSWORD")), nil
}

// ---------------------------------------------------------------- adapters

// Bucket is an S3 bucket.
type Bucket struct {
	C    *awsapi.Client
	Name string
}

// Get implements freecheck.Objects.
func (b Bucket) Get(ctx context.Context, k string) ([]byte, error) {
	return b.C.GetObject(ctx, b.Name, k)
}

// Put implements freecheck.Objects.
func (b Bucket) Put(ctx context.Context, k, ct string, body []byte) error {
	return b.C.PutObject(ctx, b.Name, k, ct, body)
}

// Delete implements freecheck.Objects.
func (b Bucket) Delete(ctx context.Context, k string) error { return b.C.DeleteObject(ctx, b.Name, k) }

// Queues sends probe groups to each region's FIFO queue. The message group
// is the destination address, so one probe host at a time works on it; the
// deduplication ID is the group and attempt.
type Queues struct {
	URLs    map[string]string // region to queue URL
	clients sync.Map
}

// Send implements freecheck.Sender.
func (q *Queues) Send(ctx context.Context, region string, g probemsg.Group) error {
	u, ok := q.URLs[region]
	if !ok {
		return fmt.Errorf("no probe queue for region %q", region)
	}
	c, _ := q.clients.LoadOrStore(region, awsapi.NewClient(region))
	b, err := json.Marshal(g)
	if err != nil {
		return err
	}
	failed, err := c.(*awsapi.Client).SendMessageBatch(ctx, u, []awsapi.Entry{{ID: "g", Body: string(b), GroupID: MessageGroup(g), DedupID: DedupID(g)}})
	if err != nil {
		return err
	}
	if f, ok := failed["g"]; ok {
		return errors.New("sqs: " + f)
	}
	return nil
}

// MessageGroup is a group's FIFO message group: its destination address, so
// one probe host at a time works on an address in a region. A monitoring
// group's address is in its target; a DNSSEC or identity-provider group has
// none and goes by its host name.
func MessageGroup(g probemsg.Group) string {
	switch {
	case g.Addr != "":
		return g.Addr
	case g.Mon != nil && g.Mon.Addr != "":
		return g.Mon.Addr
	case g.Mon != nil:
		return "name-" + g.Mon.Host
	}
	return "fetch-" + g.CheckID
}

// DedupID names a group for SQS's five-minute deduplication. The check ID is
// part of it: group numbers restart with every check, and monitoring's are
// job IDs.
func DedupID(g probemsg.Group) string {
	return fmt.Sprintf("%s-%d-%d", g.CheckID, g.GroupID, g.Attempt)
}

// Mail sends through SES.
type Mail struct {
	C               *awsapi.Client
	From, ConfigSet string
}

// Send implements freecheck.Mailer.
func (m Mail) Send(ctx context.Context, to string, e report.Email, tags map[string]string) (string, error) {
	return m.C.SendEmail(ctx, awsapi.Email{From: m.From, To: to, Subject: e.Subject, Text: e.Text, ConfigurationSet: m.ConfigSet, Tags: tags})
}

// Ref reads reference data from the refdata bucket, keeping each source for
// an hour.
type Ref struct {
	Store         refdata.Store
	Results       Bucket // the lab anchors are published there by the lab host
	LabAnchorsKey string

	mu    sync.Mutex
	until time.Time
	snap  *rootstore.Snapshot
	lg    *refdata.LastGood
	idx   []ccadb.Entry
	cdn   cdnranges.Set
	labs  []*x509.Certificate
}

func (r *Ref) fresh() bool { return time.Now().Before(r.until) }

func (r *Ref) load(ctx context.Context) error {
	if r.fresh() && r.snap != nil {
		return nil
	}
	snap, lg, err := refdata.LoadRootStore(ctx, r.Store)
	if err != nil {
		return err
	}
	idx, _, err := refdata.LoadCCADB(ctx, r.Store)
	if err != nil {
		slog.Warn("CCADB index unavailable", "err", err)
	}
	cdn, _, err := refdata.LoadCDNRanges(ctx, r.Store)
	if err != nil {
		slog.Warn("CDN ranges unavailable", "err", err)
	}
	r.snap, r.lg, r.idx, r.cdn, r.until = snap, lg, idx, cdn, time.Now().Add(time.Hour)
	return nil
}

// RootStore implements freecheck.RefData.
func (r *Ref) RootStore(ctx context.Context) (*rootstore.Snapshot, *refdata.LastGood, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.load(ctx); err != nil {
		return nil, nil, err
	}
	return r.snap, r.lg, nil
}

// CCADB implements freecheck.RefData.
func (r *Ref) CCADB(ctx context.Context) ([]ccadb.Entry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.load(ctx); err != nil {
		return nil, err
	}
	return r.idx, nil
}

// CDN implements freecheck.RefData.
func (r *Ref) CDN(ctx context.Context) (cdnranges.Set, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.load(ctx); err != nil {
		return nil, err
	}
	return r.cdn, nil
}

// LabAnchors implements freecheck.RefData.
func (r *Ref) LabAnchors(ctx context.Context) ([]*x509.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.labs != nil && r.fresh() {
		return r.labs, nil
	}
	if r.LabAnchorsKey == "" {
		return nil, errors.New("no lab anchors configured")
	}
	b, err := r.Results.Get(ctx, r.LabAnchorsKey)
	if err != nil {
		return nil, err
	}
	r.labs, err = lab.ParseAnchors(b)
	return r.labs, err
}

// DiscoveryGuard is the deny list's first check in discovery, plus our own
// VPC ranges. A stale list does not stop discovery (the probe hosts, which
// hold their own copy, refuse to probe without a current one); it only
// stops names being skipped early.
type DiscoveryGuard struct {
	List  *denylist.Guard
	Extra []netip.Prefix
}

// CheckName implements discovery.Guard.
func (g DiscoveryGuard) CheckName(n string) error {
	if err := g.List.CheckName(n, time.Now()); err != nil && !errors.Is(err, denylist.ErrNoCurrentList) {
		return err
	}
	return nil
}

// CheckAddr implements discovery.Guard.
func (g DiscoveryGuard) CheckAddr(a netip.Addr) error {
	if err := g.List.CheckAddr(a, time.Now()); err != nil && !errors.Is(err, denylist.ErrNoCurrentList) {
		return err
	}
	return guard.Check(a, g.Extra...)
}

// Prefixes parses a comma-separated prefix list.
func Prefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			x, err := netip.ParsePrefix(p)
			if err != nil {
				return nil, err
			}
			out = append(out, x)
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- assembly

// App is the assembled dependencies.
type App struct {
	AWS      *awsapi.Client
	Secrets  Secrets
	Deps     *freecheck.Deps
	DenyList *denylist.Guard
	Log      *slog.Logger
}

// Close releases the database.
func (a *App) Close() {
	if a.Deps != nil && a.Deps.DB != nil {
		a.Deps.DB.Close()
	}
}

// LoadAgent assembles the extraction agent's few dependencies (Stage 4):
// the database as pqr_app and an AWS client for the converted bucket. It
// reads no application secret: the agent holds nothing it does not need.
func LoadAgent(ctx context.Context, log *slog.Logger) (*App, error) {
	if err := Require("AWS_REGION", "PQR_BASE_URL"); err != nil {
		return nil, err
	}
	c := awsapi.NewClient(Get("AWS_REGION"))
	dsn, err := DSN(ctx, c)
	if err != nil {
		return nil, err
	}
	db, err := store.Open(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	return &App{AWS: c, Log: log, Deps: &freecheck.Deps{DB: db, BaseURL: Get("PQR_BASE_URL"), Log: log}}, nil
}

// Load assembles the dependencies. The web service needs fewer of them;
// variables it does not set leave the matching dependency empty.
func Load(ctx context.Context, log *slog.Logger) (*App, error) {
	if err := Require("AWS_REGION", "PQR_BASE_URL"); err != nil {
		return nil, err
	}
	c := awsapi.NewClient(Get("AWS_REGION"))
	sec, err := LoadSecrets(ctx, c)
	if err != nil {
		return nil, err
	}
	dsn, err := DSN(ctx, c)
	if err != nil {
		return nil, err
	}
	db, err := store.Open(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	a := &App{AWS: c, Secrets: sec, Log: log}
	d := &freecheck.Deps{DB: db, TokenKey: sec.TokenKey, BaseURL: Get("PQR_BASE_URL"), Rule: classify.ChromeP256, Log: log,
		PDF: report.PDFRenderer{Typst: Get("PQR_TYPST")}, PDFOptional: Get("PQR_PDF_OPTIONAL") == "true"}
	a.Deps = d
	if b := Get("PQR_REPORTS_BUCKET"); b != "" {
		d.Reports = Bucket{c, b}
	}
	results := Bucket{c, Get("PQR_RESULTS_BUCKET")}
	if results.Name != "" {
		d.Results = results
	}
	if from := Get("PQR_MAIL_FROM"); from != "" {
		d.Mail = Mail{C: c, From: from, ConfigSet: Get("PQR_SES_CONFIG_SET")}
	}
	if ns := Get("PQR_METRICS_NAMESPACE"); ns != "" {
		d.Metrics = func(ctx context.Context, name string, v float64) {
			if err := c.PutMetrics(ctx, ns, []awsapi.Metric{{Name: name, Value: v}}); err != nil {
				log.Warn("metric", "name", name, "err", err)
			}
		}
	}
	if q := Get("PQR_PROBE_QUEUES"); q != "" {
		var urls map[string]string
		if err := json.Unmarshal([]byte(q), &urls); err != nil {
			return nil, fmt.Errorf("PQR_PROBE_QUEUES: %w", err)
		}
		d.Probes = &Queues{URLs: urls}
		for _, r := range strings.Split(Get("PQR_PROBE_REGIONS"), ",") {
			if r = strings.TrimSpace(r); r != "" {
				if _, ok := urls[r]; !ok {
					return nil, fmt.Errorf("PQR_PROBE_REGIONS names %s, which has no queue", r)
				}
				d.Regions = append(d.Regions, r)
			}
		}
	}
	if b := Get("PQR_REFDATA_BUCKET"); b != "" {
		// Stage 5: the lab publishes its roots to the US stack's results
		// bucket; the EU stack reads them there (PQR_LAB_ANCHORS_BUCKET).
		anchors := results
		if ab := Get("PQR_LAB_ANCHORS_BUCKET"); ab != "" {
			anchors = Bucket{c, ab}
		}
		d.Ref = &Ref{Store: refStore{c, b}, Results: anchors, LabAnchorsKey: Get("PQR_LAB_ANCHORS_KEY")}
	}
	if Get("PQR_DENYLIST_BUCKET") != "" {
		pub, err := denyListKey(ctx, c)
		if err != nil {
			return nil, err
		}
		a.DenyList = denylist.NewGuard(pub)
		fetch := func(ctx context.Context) ([]byte, error) {
			return c.GetObject(ctx, Get("PQR_DENYLIST_BUCKET"), "denylist/signed.json")
		}
		if b, err := fetch(ctx); err == nil {
			_ = a.DenyList.Update(b, time.Now())
		}
		go a.DenyList.Run(ctx, fetch, 5*time.Minute, func(denylist.Status) {})
		extra, err := Prefixes(Get("PQR_REFUSE_PREFIXES"))
		if err != nil {
			return nil, err
		}
		d.Guard = DiscoveryGuard{List: a.DenyList, Extra: extra}
	}
	if id := Get("PQR_CERTSPOTTER_SECRET_ID"); id != "" {
		// Stage 0's certificate-search secret: the key as a plain string.
		k, err := c.GetSecretString(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("certificate-search key: %w", err)
		}
		sec.CertSpotter = strings.TrimSpace(k)
	}
	if sec.CertSpotter != "" {
		plan := Get("PQR_CT_PLAN")
		if plan == "" {
			plan = "large"
		}
		cl, err := ctsearch.New(sec.CertSpotter, plan)
		if err != nil {
			return nil, err
		}
		if u := Get("PQR_CT_BASE_URL"); u != "" {
			cl.BaseURL = u // the load test's replay server
		}
		// Two worker tasks share the API's per-second and per-minute limits.
		lim := ctsearch.Plans[plan]
		lim.PerSecond, lim.PerMinute = max(lim.PerSecond/2, 1), max(lim.PerMinute/2, 1)
		cl.Limiter = ctsearch.NewLimiter(lim, nil)
		d.CT, d.CTLimits = &discovery.DBCT{DB: db, Client: cl}, ctsearch.Plans[plan]
	}
	d.DNS = &dnsq.Client{Server: Get("PQR_DNS_SERVER")}
	if dom := Get("PQR_CANARY_LAB_DOMAIN"); dom != "" {
		d.Canary = &freecheck.Canary{Email: Get("PQR_CANARY_EMAIL"), LabDomain: dom, SiteHost: Get("PQR_SITE_HOST")}
	}
	return a, nil
}

type refStore struct {
	c      *awsapi.Client
	bucket string
}

func (s refStore) Get(ctx context.Context, k string) ([]byte, error) {
	return s.c.GetObject(ctx, s.bucket, k)
}
func (s refStore) Put(ctx context.Context, k, ct string, b []byte) error {
	return s.c.PutObject(ctx, s.bucket, k, ct, b)
}

func denyListKey(ctx context.Context, c *awsapi.Client) (*ecdsa.PublicKey, error) {
	if id := Get("PQR_DENYLIST_KEY_ID"); id != "" {
		return awsapi.KMSSigner{C: c, KeyID: id}.PublicKey(ctx)
	}
	return nil, errors.New("PQR_DENYLIST_KEY_ID is not set")
}

// DecodeKey decodes a base64 key from a flag or variable.
func DecodeKey(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
