// Package app is R1's signed-in application (Stage 3 plan, "Identity and
// tenancy" and "Suppliers, questions, campaigns and the portal"): the buyer's
// suppliers, campaigns, users and triage list under /app/, the supplier
// portal under /portal/, and the signer's grading queue under /staff/.
//
// Every route is in one table (Routes), with the roles that may call it and
// the tenant flag it needs. The route suite calls every route as every role
// against two seeded tenants and fails if a response names the other
// tenant's data (acceptance test U-02). Isolation itself is the database's:
// every handler's queries run in a transaction that acts as the signed-in
// principal, as pqr_app, under forced row security.
package app

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rating_pqc/dirsync"
	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/offline"
	"github.com/paymanprime/rating_pqc/region"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/tenancy"
)

//go:embed templates/*.html assets/app.css assets/passkey.js
var files embed.FS

// Mailer sends one email and returns the provider's message id.
type Mailer interface {
	Send(ctx context.Context, to string, e report.Email, tags map[string]string) (string, error)
}

// Uploads presigns a browser upload to the quarantine bucket.
type Uploads interface {
	PresignPost(ctx context.Context, p awsapi.PostPolicy) (awsapi.PostForm, error)
}

// Pages reads converted page images and text (the converted bucket). The
// original upload is never served to a person.
type Pages interface {
	Get(ctx context.Context, key string) ([]byte, error)
}

// Converter starts conversion of an uploaded object in the sandbox.
type Converter interface {
	Convert(ctx context.Context, artefactID, key string) error
}

// Config is the application's configuration.
type Config struct {
	BaseURL          string // https://pqr.example
	CSRFKey          []byte
	TokenKey         []byte // campaign links: HMAC of the campaign id
	Insecure         bool   // local development over plain HTTP
	ContactEmail     string
	QuarantineBucket string
	QuarantineKey    string // KMS key ARN uploads are encrypted with
	MaxUpload        int64  // 25 MB
}

// Server is the application.
type Server struct {
	Cfg       Config
	DB        *sql.DB // as pqr_app
	Grader    *sql.DB // as pqr_grader: the staff routes only
	Mail      Mailer
	Uploads   Uploads
	Pages     Pages
	Converter Converter
	Staff     *StaffAuth // the signer's single sign-on; nil turns the staff routes off
	Impact    Impact     // how a grade would move buyers' bands; nil skips the check
	Evidence  *Evidence  // signed-handshake evidence; nil turns it off
	Exports   *Exports   // regulator packs; nil leaves packs undownloadable
	SSO       *SSO       // single sign-on through the broker; nil turns it off
	// Directory is the broker's Directory Sync (Stage 6), for linking a
	// directory; nil turns linking off.
	Directory *dirsync.Broker
	// OnPrem is the on-premises verifier (Stage 6); nil turns it off.
	OnPrem      *offline.Service
	OnPremImage string // the bundle's image, by digest, for the instructions
	// RequirePasskeys makes owners prove a passkey before owner-only routes.
	RequirePasskeys bool
	// V3Graders are staff who may use only the blind-grading view (V3's
	// outside grader).
	V3Graders map[string]bool
	// Analysts are staff who grade the queue (Stage 5, the evidence
	// analyst): a grade of theirs that would move a band waits for a
	// signer; they may not confirm verified grades, resolve
	// contradictions or act on disputes.
	Analysts map[string]bool
	// SampleKey picks the analysts' grades a signer grades again, blind
	// (grading.Selected); nil turns double grading off.
	SampleKey []byte
	// Region is this stack's region and the others' addresses (Stage 5): a
	// tenant that lives elsewhere is redirected there, never served.
	Region region.Config
	// ConnectorKey seals the risk-platform connector's client secrets; by
	// default derived from the token key (the worker opens them with the
	// same key).
	ConnectorKey []byte
	// ProfileMethod is the method a tenant's ratings use now, under which a
	// custom profile's upgrade check runs (ratings.Deps.MethodAt); nil: 1.1.
	ProfileMethod func(ctx context.Context, tx *sql.Tx, tenant string, at time.Time) (score.Method, error)
	// RescoreTenant re-scores every supplier of a tenant, in the caller's
	// transaction (ratings.RescoreTenant): a custom profile was approved.
	RescoreTenant func(ctx context.Context, tx *sql.Tx, tenant string) error
	// AuditRole is the worker role that delivers audit records to a
	// customer's bucket (PQR_AUDIT_DELIVERY_ROLE): the audit screen shows the
	// bucket policy that admits it, for the tenant's own prefix only.
	AuditRole string
	Bank      *evidence.Bank
	Now       func() time.Time
	Log       *slog.Logger

	tmpl    *template.Template
	limiter *limiter
}

// New prepares a server.
func New(cfg Config, db *sql.DB, log *slog.Logger) (*Server, error) {
	if len(cfg.CSRFKey) < 32 || len(cfg.TokenKey) < 32 {
		return nil, errors.New("app: CSRF and token keys must be 32 bytes or more")
	}
	if cfg.MaxUpload == 0 {
		cfg.MaxUpload = 25 << 20
	}
	t, err := template.New("").Funcs(funcs).ParseFS(files, "templates/*.html")
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	return &Server{Cfg: cfg, DB: db, Bank: evidence.Default(), Log: log, tmpl: t, limiter: newLimiter()}, nil
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Who may call a route.
type Who string

const (
	Public      Who = "public"      // no session
	AnyUser     Who = "any"         // any signed-in user
	BuyerRead   Who = "buyer"       // a tenant's owner, analyst or viewer
	BuyerWrite  Who = "buyer-write" // owner or analyst
	OwnerOnly   Who = "owner"
	SupplierWho Who = "supplier" // a supplier contact
	StaffWho    Who = "staff"    // the signer, through single sign-on
)

func (w Who) allows(r tenancy.Role) bool {
	switch w {
	case Public:
		return true
	case AnyUser:
		return r != ""
	case BuyerRead:
		return r == tenancy.Owner || r == tenancy.Analyst || r == tenancy.Viewer
	case BuyerWrite:
		return r == tenancy.Owner || r == tenancy.Analyst
	case OwnerOnly:
		return r == tenancy.Owner
	case SupplierWho:
		return r == tenancy.Supplier
	}
	return false
}

// Route is one entry in the route table.
type Route struct {
	Method string
	Path   string // net/http pattern path
	Who    Who
	Flag   string // tenant flag the route needs (buyer routes), or ""
	H      func(*Call) error
}

// Call is one request to a handler.
type Call struct {
	W       http.ResponseWriter
	R       *http.Request
	S       *Server
	P       tenancy.Principal // the signed-in principal; zero for public routes
	Email   string
	Org     string // tenant or supplier name
	session []byte // SHA-256 of the session cookie
	staff   *staffSession
}

// Tx runs f acting as the call's principal.
func (c *Call) Tx(f func(*sql.Tx) error) error {
	return tenancy.Tx(c.R.Context(), c.S.DB, c.P, f)
}

// ErrNotFound renders 404; handlers return it when a row is not visible,
// which is how another tenant's data looks from here.
var ErrNotFound = errors.New("not found")

// userError is shown to the user as is.
type userError struct {
	code int
	msg  string
}

func (e *userError) Error() string { return e.msg }

// Bad is a 400 with a message for the user.
func Bad(format string, a ...any) error {
	return &userError{http.StatusBadRequest, fmt.Sprintf(format, a...)}
}

// Routes is the route table. The route suite reads it.
func (s *Server) Routes() []Route {
	var rs []Route
	for _, g := range [][]Route{s.signinRoutes(), s.buyerRoutes(), s.triageRoutes(), s.portalRoutes(), s.staffRoutes(),
		s.evidenceRoutes(), s.disputeRoutes(), s.exportRoutes(), s.apiRoutes(), s.passkeyRoutes(), s.ssoRoutes(), s.v3Routes(),
		s.idpRoutes(), s.connectorRoutes(), s.profileRoutes(), s.auditRoutes(), s.directoryRoutes(), s.platformRoutes(), s.onpremRoutes()} {
		rs = append(rs, g...)
	}
	return rs
}

// Handler serves /app/, /portal/ and /staff/.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.Routes() {
		rt := rt
		mux.HandleFunc(rt.Method+" "+rt.Path, func(w http.ResponseWriter, r *http.Request) { s.serve(rt, w, r) })
	}
	mux.HandleFunc("GET /app/static/app.css", func(w http.ResponseWriter, r *http.Request) {
		b, _ := fs.ReadFile(files, "assets/app.css")
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("GET /app/static/passkey.js", func(w http.ResponseWriter, r *http.Request) {
		b, _ := fs.ReadFile(files, "assets/passkey.js")
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(b)
	})
	for _, p := range []string{"/app/", "/portal/", "/staff/"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			s.page(w, http.StatusNotFound, "error", view{Title: "Not found", Error: "There is no page here."})
		})
	}
	return s.headers(mux)
}

// Content-Security-Policy: our own styles and images, forms to us; the
// upload page may also post to the quarantine bucket.
const csp = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Content-Security-Policy", csp)
		h.Set("Cache-Control", "no-store")
		if r.Method == http.MethodPost {
			limit := int64(evidence.MaxImportBytes + 64<<10)
			if strings.HasSuffix(r.URL.Path, "/upload") && strings.Contains(r.URL.Path, "/onprem/") {
				limit = offline.MaxLog + 64<<10 // an on-premises run log
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) serve(rt Route, w http.ResponseWriter, r *http.Request) {
	c := &Call{W: w, R: r, S: s}
	if rt.Who == StaffWho {
		if s.Staff == nil {
			s.page(w, http.StatusNotFound, "error", view{Title: "Not found", Error: "There is no page here."})
			return
		}
		ss, ok := s.Staff.session(r)
		if !ok {
			http.Redirect(w, r, "/staff/signin", http.StatusSeeOther)
			return
		}
		c.staff = ss
		if s.v3Only(c, rt) {
			s.v3Refuse(w, r, c)
			return
		}
		if s.analystBarred(c, rt) {
			s.analystRefuse(w, r, c)
			return
		}
	} else if rt.Who != Public {
		if !s.loadSession(c) {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/app/signin?next="+url.QueryEscape(r.URL.Path), http.StatusSeeOther)
			} else {
				s.page(w, http.StatusUnauthorized, "error", view{Title: "Signed out", Error: "Your session has ended. Sign in again."})
			}
			return
		}
		if c.P.Tenant != "" && !s.inRegion(c) {
			return
		}
		if !rt.Who.allows(c.P.Role) {
			s.page(w, http.StatusForbidden, "error", c.view("Not allowed", "Your role does not allow this."))
			return
		}
		if !s.requirePasskey(c, rt) {
			return
		}
	}
	if r.Method == http.MethodPost && rt.Who != StaffWho && !s.csrfOK(c) {
		s.page(w, http.StatusForbidden, "error", c.view("Form expired", "The form had expired. Go back, reload the page and try again."))
		return
	}
	// A malformed identifier names nothing: answer before any query runs.
	if strings.Contains(rt.Path, "{id}") && !uuidLike(r.PathValue("id")) {
		s.page(w, http.StatusNotFound, "error", c.view("Not found", "There is nothing here, or it is not yours to see."))
		return
	}
	if rt.Flag != "" && c.P.Tenant != "" {
		on, err := s.flag(c, rt.Flag)
		if err != nil {
			s.fail(c, err)
			return
		}
		if !on {
			s.page(w, http.StatusNotFound, "error", c.view("Not available", "This part of the product is not switched on for your organisation yet."))
			return
		}
	}
	if err := rt.H(c); err != nil {
		s.fail(c, err)
	}
}

// inRegion reports whether the caller's tenant lives in this stack's
// region. If not, a GET is redirected to the same page in its region, any
// other request is answered 421 with a link; the tenant's rows here (kept
// for seven days after a move) are never served.
func (s *Server) inRegion(c *Call) bool {
	r, base, err := s.Region.Elsewhere(c.R.Context(), s.DB, c.P.Tenant)
	if err != nil {
		s.fail(c, err)
		return false
	}
	if r == "" {
		return true
	}
	if base != "" && c.R.Method == http.MethodGet {
		http.Redirect(c.W, c.R, base+c.R.URL.RequestURI(), http.StatusTemporaryRedirect)
		return false
	}
	msg := "Your organisation's data is held in another region."
	if base != "" {
		msg += " Continue at " + base + "/app/."
	}
	s.page(c.W, http.StatusMisdirectedRequest, "error", view{Title: "Another region", Error: msg})
	return false
}

func (s *Server) fail(c *Call, err error) {
	var ue *userError
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, sql.ErrNoRows):
		s.page(c.W, http.StatusNotFound, "error", c.view("Not found", "There is nothing here, or it is not yours to see."))
	case errors.As(err, &ue):
		s.page(c.W, ue.code, "error", c.view("Please check", ue.msg))
	default:
		s.Log.Error("app", "path", c.R.URL.Path, "err", err)
		s.page(c.W, http.StatusInternalServerError, "error", c.view("Something went wrong", "Something went wrong on our side. Try again in a minute."))
	}
}

// flag reads a tenant flag in the caller's own context.
func (s *Server) flag(c *Call, name string) (bool, error) {
	var on bool
	err := c.Tx(func(tx *sql.Tx) error {
		err := tx.QueryRow(`SELECT enabled FROM pqr.tenant_flag WHERE tenant_id = $1 AND flag = $2`, c.P.Tenant, name).Scan(&on)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	return on, err
}

// ---------------------------------------------------------------- sessions

func (s *Server) cookie(name string) string {
	if s.Cfg.Insecure {
		return "pqr_" + name
	}
	return "__Host-pqr_" + name // Secure, Path=/, no Domain
}

func hash(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

func randomToken() (string, []byte) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b), b
}

func (s *Server) loadSession(c *Call) bool {
	ck, err := c.R.Cookie(s.cookie("session"))
	if err != nil {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(ck.Value)
	if err != nil || len(raw) != 32 {
		return false
	}
	return s.principal(c, hash(raw))
}

// principal loads the session with this hash into the call.
func (s *Server) principal(c *Call, session []byte) bool {
	c.session = session
	var uid, email, role string
	var tenant, supplier, org sql.NullString
	err := s.DB.QueryRowContext(c.R.Context(), `SELECT user_id::text, email, tenant_id::text, supplier_id::text, role, coalesce(org_name, '')
		FROM pqr.session_principal($1)`, c.session).Scan(&uid, &email, &tenant, &supplier, &role, &org)
	if err != nil {
		return false
	}
	c.P = tenancy.Principal{Tenant: tenant.String, Supplier: supplier.String, User: uid, Role: tenancy.Role(role), Actor: "user:" + uid}
	c.Email, c.Org = email, org.String
	return c.P.Validate() == nil
}

func (s *Server) setSession(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{Name: s.cookie("session"), Value: value, Path: "/", HttpOnly: true, Secure: !s.Cfg.Insecure,
		SameSite: http.SameSiteLaxMode, MaxAge: 7 * 86400})
}

// ---------------------------------------------------------------- CSRF

// csrfToken binds forms to the session, or before sign-in to the browser
// cookie the sign-in link is also bound to.
func (s *Server) csrfToken(c *Call) string {
	if c.session != nil {
		return s.mac("session:" + base64.RawURLEncoding.EncodeToString(c.session))
	}
	return s.mac("browser:" + s.browser(c))
}

func (s *Server) mac(v string) string {
	m := hmac.New(sha256.New, s.Cfg.CSRFKey)
	m.Write([]byte("app-csrf:" + v))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// browser returns this browser's binding cookie, setting one if needed.
func (s *Server) browser(c *Call) string {
	if ck, err := c.R.Cookie(s.cookie("browser")); err == nil && len(ck.Value) == 43 {
		return ck.Value
	}
	v, _ := randomToken()
	http.SetCookie(c.W, &http.Cookie{Name: s.cookie("browser"), Value: v, Path: "/", HttpOnly: true, Secure: !s.Cfg.Insecure,
		SameSite: http.SameSiteLaxMode, MaxAge: 30 * 86400})
	// Visible to this request's later reads too.
	c.R.AddCookie(&http.Cookie{Name: s.cookie("browser"), Value: v})
	return v
}

func (s *Server) csrfOK(c *Call) bool {
	if o := c.R.Header.Get("Origin"); o != "" {
		want, err := url.Parse(s.Cfg.BaseURL)
		if err != nil || !strings.EqualFold(o, want.Scheme+"://"+want.Host) {
			return false
		}
	}
	tok := c.R.PostFormValue("csrf")
	if c.session != nil {
		return hmac.Equal([]byte(tok), []byte(s.mac("session:"+base64.RawURLEncoding.EncodeToString(c.session))))
	}
	ck, err := c.R.Cookie(s.cookie("browser"))
	return err == nil && hmac.Equal([]byte(tok), []byte(s.mac("browser:"+ck.Value)))
}

// ---------------------------------------------------------------- rendering

// view is what every page template gets.
type view struct {
	Title, Error, Notice string
	CSRF                 string
	Email, Org           string
	Role                 tenancy.Role
	Supplier             bool
	Staff                string
	Data                 any
}

func (c *Call) view(title, errMsg string) view {
	v := view{Title: title, Error: errMsg, Email: c.Email, Org: c.Org, Role: c.P.Role, Supplier: c.P.Role == tenancy.Supplier}
	if c.staff != nil {
		v.Staff = c.staff.Name
	}
	return v
}

// render shows a page with data.
func (c *Call) render(name, title string, data any) error {
	v := c.view(title, "")
	v.Data, v.CSRF = data, c.S.csrfToken(c)
	v.Notice = c.notice()
	c.S.page(c.W, http.StatusOK, name, v)
	return nil
}

func (s *Server) page(w http.ResponseWriter, code int, name string, v view) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := s.tmpl.ExecuteTemplate(w, name+".html", v); err != nil {
		s.Log.Error("template", "page", name, "err", err)
	}
}

// notice is the message a redirect carried. Only the application's own
// redirects carry one: a link someone else crafted shows none.
func (c *Call) notice() string {
	q := c.R.URL.Query()
	if n := q.Get("notice"); n != "" && len(n) < 200 && hmac.Equal([]byte(q.Get("ns")), []byte(c.S.mac("notice:" + n)[:16])) {
		return n
	}
	return ""
}

// redirect after a POST, with an optional notice for the next page.
func (c *Call) redirect(path, notice string) error {
	if notice != "" {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		path += sep + "notice=" + url.QueryEscape(notice) + "&ns=" + c.S.mac("notice:" + notice)[:16]
	}
	http.Redirect(c.W, c.R, path, http.StatusSeeOther)
	return nil
}

var funcs = template.FuncMap{
	"date": func(t any) string {
		switch v := t.(type) {
		case time.Time:
			if v.IsZero() {
				return ""
			}
			return v.UTC().Format("2 Jan 2006")
		case *time.Time:
			if v == nil {
				return ""
			}
			return v.UTC().Format("2 Jan 2006")
		case sql.NullTime:
			if !v.Valid {
				return ""
			}
			return v.Time.UTC().Format("2 Jan 2006")
		}
		return ""
	},
	"pct":   func(f float64) string { return fmt.Sprintf("%.0f%%", 100*f) },
	"roles": func() []string { return []string{"data", "auth", "portal", "admin", "mail", "marketing"} },
	"f1":    func(f float64) string { return fmt.Sprintf("%.1f", f) },
	"f2":    func(f float64) string { return fmt.Sprintf("%.2f", f) },
	"grade": func(g int) string {
		if g < 0 {
			return ""
		}
		return fmt.Sprintf("E%d", g)
	},
	"join":       strings.Join,
	"replace":    strings.ReplaceAll,
	"verifyname": VerifyName,
	"kib": func(n int64) string {
		if n < 1<<20 {
			return fmt.Sprintf("%d KiB", (n+1023)>>10)
		}
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	},
}

// ---------------------------------------------------------------- rate limiting

// limiter bounds sign-in requests per address and per email, in memory per
// web task: ten a minute per address, five an hour per email.
type limiter struct {
	mu   sync.Mutex
	seen map[string][]time.Time
}

func newLimiter() *limiter { return &limiter{seen: map[string][]time.Time{}} }

func (l *limiter) allow(key string, n int, per time.Duration, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	keep := l.seen[key][:0]
	for _, t := range l.seen[key] {
		if now.Sub(t) < per {
			keep = append(keep, t)
		}
	}
	if len(keep) >= n {
		l.seen[key] = keep
		return false
	}
	l.seen[key] = append(keep, now)
	if len(l.seen) > 100000 {
		l.seen = map[string][]time.Time{}
	}
	return true
}

// campaignFromToken checks a campaign link (evidence.CampaignToken: the
// campaign id and an HMAC tag, so a link cannot be forged or moved to
// another campaign) and returns its campaign id.
func campaignFromToken(key []byte, tok string) (string, bool) {
	id, _, ok := strings.Cut(tok, ".")
	if !ok || !uuidLike(id) {
		return "", false
	}
	return id, hmac.Equal([]byte(tok), []byte(evidence.CampaignToken(key, id)))
}

func uuidLike(s string) bool {
	return len(s) == 36 && tenancy.Principal{Tenant: s, Role: tenancy.Owner, Actor: "x"}.Validate() == nil
}
