// Package site is the free check's web application (Stage 1 plan, "The web
// application and its TLS front"): the form, verification, the status page
// and the report links. It runs behind a Network Load Balancer that passes
// TCP through with PROXY protocol v2; the service terminates TLS itself.
package site

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"errors"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rating_pqc/discovery/normalise"
	"github.com/paymanprime/rating_pqc/freecheck"
	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/report"
)

//go:embed templates/*.html assets/site.css
var files embed.FS

// Config is the site's configuration.
type Config struct {
	BaseURL      string // https://pqr.example
	SiteKey      string // Turnstile site key (public)
	CSRFKey      []byte
	Insecure     bool   // local development over plain HTTP: cookies without Secure
	ScannerInfo  string // URL of the scanner's description and opt-out page
	ContactEmail string
	// SecurityContact receives vulnerability reports (default security@ the
	// site's domain).
	SecurityContact string
}

// Server serves the site.
type Server struct {
	Cfg       Config
	Deps      *freecheck.Deps
	Turnstile interface {
		Verify(ctx context.Context, token, remoteIP string) error
	}
	Email interface {
		Check(ctx context.Context, raw string) (addr, domain string, err error)
	}
	Log *slog.Logger

	tmpl    *template.Template
	limiter *ipLimiter
}

// New prepares a server.
func New(cfg Config, d *freecheck.Deps, ts *Turnstile, ec EmailChecker, log *slog.Logger) (*Server, error) {
	if len(cfg.CSRFKey) < 32 {
		return nil, errors.New("site: CSRF key shorter than 32 bytes")
	}
	t, err := template.New("").Funcs(template.FuncMap{"lower": strings.ToLower}).ParseFS(files, "templates/*.html")
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	return &Server{Cfg: cfg, Deps: d, Turnstile: ts, Email: ec, Log: log, tmpl: t, limiter: newIPLimiter(10, time.Minute)}, nil
}

// Handler returns the site's routes wrapped in the security headers.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.form)
	mux.HandleFunc("POST /check", s.submit)
	mux.HandleFunc("GET /verify/{token}", s.verifyPage)
	mux.HandleFunc("POST /verify/{token}", s.verify)
	mux.HandleFunc("GET /status/{token}", s.status)
	mux.HandleFunc("GET /r/{file}", s.report)
	mux.HandleFunc("GET /method", s.static("method"))
	mux.HandleFunc("GET /terms", s.static("terms"))
	mux.HandleFunc("GET /privacy", s.static("privacy"))
	mux.HandleFunc("GET /security", s.static("security"))
	mux.HandleFunc("GET /.well-known/security.txt", s.securityTxt)
	mux.HandleFunc("GET /static/site.css", s.css("assets/site.css"))
	mux.HandleFunc("GET /static/report.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(report.CSS())
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	// Stage 6 (A-1): the outside health check measures availability through
	// the front, this task and the database.
	mux.HandleFunc("GET /healthz/deep", s.deepHealth)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.fail(w, r, http.StatusNotFound, "There is no page here.")
	})
	return s.headers(mux)
}

// Content-Security-Policy: nothing by default, our own styles and images;
// the form page alone may load Turnstile's script and frame.
const (
	cspBase = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	cspForm = cspBase + "; script-src https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com"
)

func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
		h.Set("Content-Security-Policy", cspBase)
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		}
		next.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------- CSRF

func (s *Server) cookieName() string {
	if s.Cfg.Insecure {
		return "pqr_csrf"
	}
	return "__Host-pqr_csrf" // Secure, Path=/, no Domain
}

// csrfToken returns the form token for this browser, setting the cookie it is
// bound to if there is none.
func (s *Server) csrfToken(w http.ResponseWriter, r *http.Request) string {
	v := ""
	if c, err := r.Cookie(s.cookieName()); err == nil && len(c.Value) == 43 {
		v = c.Value
	} else {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		v = base64.RawURLEncoding.EncodeToString(b)
		http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: v, Path: "/", HttpOnly: true, Secure: !s.Cfg.Insecure, SameSite: http.SameSiteStrictMode, MaxAge: 86400})
	}
	return s.mac(v)
}

func (s *Server) mac(v string) string {
	m := hmac.New(sha256.New, s.Cfg.CSRFKey)
	m.Write([]byte("csrf:" + v))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// csrfOK checks the form token against the cookie and, when the browser
// sends one, the Origin header.
func (s *Server) csrfOK(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" {
		want, err := url.Parse(s.Cfg.BaseURL)
		if err != nil || !strings.EqualFold(o, want.Scheme+"://"+want.Host) {
			return false
		}
	}
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		return false
	}
	return hmac.Equal([]byte(r.PostFormValue("csrf")), []byte(s.mac(c.Value)))
}

// ---------------------------------------------------------------- pages

type page struct {
	Title    string
	CSRF     string
	SiteKey  string
	Preview  bool
	Error    string
	Email    string
	Names    string
	Lines    []normalise.Line
	Status   *freecheck.Status
	StateTxt string
	Working  bool
	Token    string
	Cfg      Config
	Accepted int
	Hellos   []codecprobe.MethodHello
	R01      bool // the probe_set_r01 flag: the method page describes R0.1's hellos only once they run
}

// methodHellos are the R0.1 hellos the method page lists, computed once.
var methodHellos = codecprobe.MethodHellos()

func (s *Server) render(w http.ResponseWriter, code int, name string, p page) {
	p.Cfg, p.Hellos = s.Cfg, methodHellos
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	if err := s.tmpl.ExecuteTemplate(w, name+".html", p); err != nil {
		s.Log.Error("template", "page", name, "err", err)
	}
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, code int, msg string) {
	s.render(w, code, "error", page{Title: http.StatusText(code), Error: msg})
}

func (s *Server) static(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=300")
		p := page{Title: strings.ToUpper(name[:1]) + name[1:]}
		if name == "method" && s.Deps != nil && s.Deps.DB != nil {
			p.R01, _ = freecheck.BoolFlag(r.Context(), s.Deps.DB, freecheck.FlagProbeSetR01)
		}
		s.render(w, http.StatusOK, name, p)
	}
}

func (s *Server) css(path string) http.HandlerFunc {
	b, _ := files.ReadFile(path)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(b)
	}
}

func (s *Server) public(ctx context.Context) bool {
	on, err := freecheck.BoolFlag(ctx, s.Deps.DB, freecheck.FlagPublic)
	return err == nil && on
}

func (s *Server) form(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", cspForm)
	s.render(w, http.StatusOK, "form", page{Title: "Check your suppliers", CSRF: s.csrfToken(w, r), SiteKey: s.Cfg.SiteKey, Preview: !s.public(r.Context())})
}

// clientAddr is the submitter's address, from the PROXY header.
func clientAddr(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, _ := netip.ParseAddr(host)
	return a.Unmap()
}

func (s *Server) submit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "The form could not be read.")
		return
	}
	if !s.csrfOK(r) {
		s.fail(w, r, http.StatusForbidden, "This form has expired. Please go back, reload the page and try again.")
		return
	}
	ip := clientAddr(r)
	if !s.limiter.allow(ip) {
		s.fail(w, r, http.StatusTooManyRequests, "Too many submissions from your network. Please wait a minute.")
		return
	}
	p := page{Title: "Check your suppliers", SiteKey: s.Cfg.SiteKey, Preview: !s.public(ctx), Email: r.PostFormValue("email"), Names: r.PostFormValue("names")}
	again := func(code int, msg string) {
		w.Header().Set("Content-Security-Policy", cspForm)
		p.CSRF, p.Error = s.csrfToken(w, r), msg
		s.render(w, code, "form", p)
	}
	if r.PostFormValue("terms") != "yes" {
		again(http.StatusBadRequest, "Please confirm that you accept the terms.")
		return
	}
	err := s.Turnstile.Verify(ctx, r.PostFormValue("cf-turnstile-response"), ip.String())
	if s.Deps.Metrics != nil {
		s.Deps.Metrics(ctx, "SiteverifyRequests", 1)
		if errors.Is(err, ErrTurnstileUnavailable) {
			s.Deps.Metrics(ctx, "SiteverifyErrors", 1)
		}
	}
	if err != nil {
		code := http.StatusBadRequest
		msg := ErrTurnstileFailed.Error()
		if errors.Is(err, ErrTurnstileUnavailable) {
			code, msg = http.StatusServiceUnavailable, ErrTurnstileUnavailable.Error()
		}
		s.Log.Info("turnstile refused", "err", err)
		again(code, msg)
		return
	}
	addr, domain, err := s.Email.Check(ctx, p.Email)
	if err != nil {
		again(http.StatusBadRequest, err.Error())
		return
	}
	if !p.Preview || s.allowlisted(ctx, domain) {
		// open, or invited
	} else {
		again(http.StatusForbidden, "The free check opens to everyone on 18 December. Until then it is open to invited organisations only.")
		return
	}
	lines := normalise.All(p.Names, normalise.PSL)
	p.Lines = lines
	p.Accepted = len(normalise.Accepted(lines))
	if p.Accepted == 0 {
		again(http.StatusBadRequest, "None of the lines names a domain or host we can check. The reasons are shown below each line.")
		return
	}
	c, err := s.Deps.Create(ctx, freecheck.NewCheck{Email: addr, EmailDomain: domain, Source: ip, Lines: lines}, func(c freecheck.Created) error {
		_, err := s.Deps.Mail.Send(ctx, addr, report.VerificationEmail(s.Cfg.BaseURL, c.VerifyToken, p.Accepted), map[string]string{"kind": "verify"})
		return err
	})
	var qe *freecheck.QuotaError
	switch {
	case errors.As(err, &qe):
		again(http.StatusTooManyRequests, qe.Error())
		return
	case err != nil:
		s.Log.Error("create check", "err", err)
		again(http.StatusInternalServerError, "Something went wrong on our side and nothing was saved. Please try again in a few minutes.")
		return
	}
	p.Token = c.StatusToken
	s.render(w, http.StatusOK, "submitted", p)
}

func (s *Server) allowlisted(ctx context.Context, domain string) bool {
	var list []string
	if err := freecheck.Flag(ctx, s.Deps.DB, freecheck.FlagAllowlist, &list); err != nil {
		return false
	}
	reg, _ := normalise.PSL(domain)
	for _, d := range list {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == domain || d == reg {
			return true
		}
	}
	return false
}

// verifyPage shows a button and changes nothing: mail scanners and link
// prefetchers follow GET links, and must not start a check.
func (s *Server) verifyPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "verify", page{Title: "Start your check", CSRF: s.csrfToken(w, r), Token: r.PathValue("token")})
}

func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || !s.csrfOK(r) {
		s.fail(w, r, http.StatusForbidden, "This page has expired. Please open the link in your email again.")
		return
	}
	if !s.limiter.allow(clientAddr(r)) {
		s.fail(w, r, http.StatusTooManyRequests, "Too many requests from your network. Please wait a minute.")
		return
	}
	status, err := s.Deps.Verify(r.Context(), r.PathValue("token"))
	switch {
	case errors.Is(err, freecheck.ErrBadToken), errors.Is(err, freecheck.ErrUsed), errors.Is(err, freecheck.ErrExpired):
		s.fail(w, r, http.StatusGone, err.Error())
	case err != nil:
		s.Log.Error("verify", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "Something went wrong on our side. Please try the link again in a few minutes.")
	default:
		http.Redirect(w, r, "/status/"+status, http.StatusSeeOther)
	}
}

var stateText = map[string]string{
	freecheck.StateSubmitted:   "Waiting for you to confirm the check from the link in your email.",
	freecheck.StateVerified:    "Confirmed. Starting.",
	freecheck.StateDiscovering: "Finding the hosts behind each domain.",
	freecheck.StateProbing:     "Measuring each endpoint.",
	freecheck.StateClassifying: "Working out each endpoint's class.",
	freecheck.StateRendering:   "Writing the report.",
	freecheck.StateDelivered:   "Done: the report link is in your email.",
	freecheck.StateExpired:     "This check was never confirmed and has expired.",
	freecheck.StateFailed:      "This check could not be completed. We have emailed you a link to try again.",
}

// status shows progress. It never shows supplier names.
func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	st, err := s.Deps.StatusByToken(r.Context(), r.PathValue("token"))
	if errors.Is(err, freecheck.ErrNotFound) {
		s.fail(w, r, http.StatusNotFound, "There is no check at this link.")
		return
	}
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "Something went wrong on our side.")
		return
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	working := st.State != freecheck.StateDelivered && st.State != freecheck.StateExpired && st.State != freecheck.StateFailed && st.State != freecheck.StateSubmitted
	if working {
		w.Header().Set("Refresh", "30")
	}
	s.render(w, http.StatusOK, "status", page{Title: "Your check", Status: &st, StateTxt: stateText[st.State], Working: working})
}

// report serves a report file for a delivered report less than seven days
// old: /r/TOKEN is the page, /r/TOKEN.pdf (or ?download=pdf) the files.
func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	token, ext, _ := strings.Cut(file, ".")
	if d := r.URL.Query().Get("download"); d != "" && ext == "" {
		ext = d
	}
	names := map[string]struct{ name, ct, as string }{
		"":     {report.NameHTML, "text/html; charset=utf-8", ""},
		"pdf":  {report.NamePDF, "application/pdf", "pqc-readiness-report.pdf"},
		"csv":  {report.NameCSV, "text/csv; charset=utf-8", "pqc-readiness-report.csv"},
		"json": {report.NameJSON, "application/json", "pqc-readiness-report.json"},
	}
	f, ok := names[ext]
	if !ok {
		s.fail(w, r, http.StatusNotFound, "There is no such file.")
		return
	}
	id, err := s.Deps.ReportByToken(r.Context(), token)
	if errors.Is(err, freecheck.ErrNotFound) {
		s.fail(w, r, http.StatusNotFound, "This report link is not valid, or more than seven days have passed since the report was delivered.")
		return
	}
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "Something went wrong on our side.")
		return
	}
	b, err := s.Deps.Reports.Get(r.Context(), freecheck.ReportKey(id, f.name))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, "This file is not available for this report.")
		return
	}
	h := w.Header()
	h.Set("Content-Type", f.ct)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	if f.as != "" {
		h.Set("Content-Disposition", `attachment; filename="`+f.as+`"`)
		h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	}
	_, _ = w.Write(b)
}

// ---------------------------------------------------------------- rate limit

// ipLimiter allows n POSTs per window per address (IPv6 by /64).
type ipLimiter struct {
	mu     sync.Mutex
	n      int
	window time.Duration
	seen   map[netip.Prefix][]time.Time
	sweep  time.Time
}

func newIPLimiter(n int, window time.Duration) *ipLimiter {
	return &ipLimiter{n: n, window: window, seen: map[netip.Prefix][]time.Time{}}
}

func (l *ipLimiter) allow(a netip.Addr) bool {
	bits := 32
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits)
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.sweep) > l.window {
		for k, ts := range l.seen {
			if now.Sub(ts[len(ts)-1]) > l.window {
				delete(l.seen, k)
			}
		}
		l.sweep = now
	}
	var keep []time.Time
	for _, t := range l.seen[p] {
		if now.Sub(t) < l.window {
			keep = append(keep, t)
		}
	}
	if len(keep) >= l.n {
		l.seen[p] = keep
		return false
	}
	l.seen[p] = append(keep, now)
	return true
}

// deepHealth answers 200 when the database answers within two seconds:
// what Route 53's health checks, from several regions, count as up.
func (s *Server) deepHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	w.Header().Set("Cache-Control", "no-store")
	if s.Deps == nil || s.Deps.DB == nil || s.Deps.DB.PingContext(ctx) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("database unavailable\n"))
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}
