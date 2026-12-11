package responder

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rating_pqc/probe/optout"
)

// Queue takes opt-out requests (SQS in production).
type Queue interface {
	Send(ctx context.Context, body string) (string, error)
}

// Limits from the Stage 0 plan.
const (
	MaxFormBytes   = 4 << 10 // requests are limited to 4 KB
	FormsPerHour   = 10      // and to ten an hour per source address
	rateWindow     = time.Hour
	maxTrackedIPs  = 100000
	contentSecPol  = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	hstsMaxAgeSecs = "max-age=31536000"
)

// Server holds the responder's handlers.
type Server struct {
	Cfg   *Config
	Queue Queue
	Log   *slog.Logger
	Now   func() time.Time

	mu    sync.Mutex
	posts map[string][]time.Time // source address -> times of recent form posts
}

// NewServer returns a responder for cfg.
func NewServer(cfg *Config, q Queue, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	return &Server{Cfg: cfg, Queue: q, Log: log, Now: time.Now, posts: map[string][]time.Time{}}
}

func secure(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", contentSecPol)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Strict-Transport-Security", hstsMaxAgeSecs)
	h.Set("Cache-Control", "no-store")
}

// HTTPS returns the handler for port 443.
func (s *Server) HTTPS() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/probing.txt", s.probingTxt)
	mux.HandleFunc("GET /ips.txt", s.ipsTxt)
	mux.HandleFunc("GET /ips.json", s.ipsJSON)
	mux.HandleFunc("GET /opt-out", s.optOutForm)
	mux.HandleFunc("POST /opt-out", s.optOutPost)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /{$}", s.page)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secure(w)
		if _, ok := s.Cfg.knownHost(r.Host); !ok {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// HTTP returns the handler for port 80: a redirect to HTTPS and nothing else,
// apart from a local health check.
func (s *Server) HTTP() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && isLoopback(r.RemoteAddr) {
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		host, ok := s.Cfg.knownHost(r.Host)
		if !ok {
			host = s.Cfg.ScannerZone
		}
		http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
}

func isLoopback(remote string) bool {
	h, _, err := net.SplitHostPort(remote)
	ip := net.ParseIP(h)
	return err == nil && ip != nil && ip.IsLoopback()
}

// ProbingTxt renders the RFC 9511 probe description file for one name. Files
// differ only in Canonical.
func (c *Config) ProbingTxt(name string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Probe description for %s's measurement hosts\n", c.Organisation)
	fmt.Fprintf(&b, "Description: %s\n", c.Description)
	for _, ct := range c.Contacts {
		fmt.Fprintf(&b, "Contact: %s\n", ct)
	}
	fmt.Fprintf(&b, "Expires: %s\n", c.Expires.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "Preferred-Languages: %s\n", c.PreferredLanguages)
	fmt.Fprintf(&b, "Canonical: https://%s/.well-known/probing.txt\n", name)
	return b.String()
}

func (s *Server) probingTxt(w http.ResponseWriter, r *http.Request) {
	name, _ := s.Cfg.knownHost(r.Host)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(s.Cfg.ProbingTxt(name)))
}

func (s *Server) sortedAddrs() []Address {
	a := append([]Address(nil), s.Cfg.Addresses...)
	sort.Slice(a, func(i, j int) bool { return a[i].Name < a[j].Name })
	return a
}

func (s *Server) ipsTxt(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "# Source addresses of %s's scanners. Every address has reverse DNS under %s.\n", s.Cfg.Organisation, s.Cfg.ScannerZone)
	for _, a := range s.sortedAddrs() {
		fmt.Fprintln(w, a.IP)
	}
}

// RequestTypes groups the published addresses by what they send, as AWS's
// scanning guidelines ask.
var RequestTypes = []struct{ ID, Description string }{
	{"tls-handshake", "TLS handshakes to public HTTPS endpoints; the connection is closed after the handshake"},
	{"http-issuer-fetch", "HTTP GET of an issuer certificate from the URL a certificate names"},
}

func (s *Server) ipsJSON(w http.ResponseWriter, _ *http.Request) {
	type group struct {
		RequestType string   `json:"request_type"`
		Description string   `json:"description"`
		IPv4        []string `json:"ipv4"`
	}
	var ips []string
	for _, a := range s.sortedAddrs() {
		ips = append(ips, a.IP+"/32")
	}
	out := struct {
		Organisation string  `json:"organisation"`
		Contact      string  `json:"contact"`
		Groups       []group `json:"groups"`
	}{s.Cfg.Organisation, strings.Join(s.Cfg.Contacts, " "), nil}
	for _, t := range RequestTypes {
		out.Groups = append(out.Groups, group{t.ID, t.Description, ips})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = pageTmpl.Execute(w, map[string]any{"C": s.Cfg, "Addrs": s.sortedAddrs(), "Types": RequestTypes})
}

type formData struct {
	C                                      *Config
	ScopeType, Scope, Email, Note, Message string
	Ref                                    string
	Review                                 bool
}

func (s *Server) optOutForm(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = formTmpl.Execute(w, formData{C: s.Cfg, ScopeType: optout.Domain})
}

// allow applies the per-address limit on form posts.
func (s *Server) allow(remote string, now time.Time) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.posts) > maxTrackedIPs {
		for k, ts := range s.posts {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) > rateWindow {
				delete(s.posts, k)
			}
		}
	}
	var recent []time.Time
	for _, t := range s.posts[host] {
		if now.Sub(t) < rateWindow {
			recent = append(recent, t)
		}
	}
	if len(recent) >= FormsPerHour {
		s.posts[host] = recent
		return false
	}
	s.posts[host] = append(recent, now)
	return true
}

func (s *Server) optOutPost(w http.ResponseWriter, r *http.Request) {
	now := s.Now()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if !s.allow(r.RemoteAddr, now) {
		w.WriteHeader(http.StatusTooManyRequests)
		_ = formTmpl.Execute(w, formData{C: s.Cfg, Message: "Too many requests from your address in the last hour. Please email " + firstMail(s.Cfg) + " instead."})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxFormBytes)
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_ = formTmpl.Execute(w, formData{C: s.Cfg, Message: "The form was too large."})
		return
	}
	host, _ := s.Cfg.knownHost(r.Host)
	req := optout.Request{
		Ref: optout.NewRef(), ScopeType: r.PostForm.Get("scope_type"), Scope: r.PostForm.Get("scope"),
		Email: r.PostForm.Get("email"), Note: r.PostForm.Get("note"), ReceivedAt: now.UTC(), Via: host,
	}
	fd := formData{C: s.Cfg, ScopeType: req.ScopeType, Scope: req.Scope, Email: req.Email, Note: req.Note}
	err := req.Validate()
	if err != nil && !errors.Is(err, optout.ErrTooBroad) {
		w.WriteHeader(http.StatusBadRequest)
		fd.Message = strings.TrimPrefix(err.Error(), optout.ErrInvalid.Error()+": ")
		_ = formTmpl.Execute(w, fd)
		return
	}
	body, _ := json.Marshal(req)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if _, qerr := s.Queue.Send(ctx, string(body)); qerr != nil {
		s.Log.Error("opt-out queue", "err", qerr, "ref", req.Ref)
		w.WriteHeader(http.StatusServiceUnavailable)
		fd.Message = "We could not record your request. Please email " + firstMail(s.Cfg) + "; we answer within four business hours."
		_ = formTmpl.Execute(w, fd)
		return
	}
	s.Log.Info("opt-out received", "ref", req.Ref, "scope_type", req.ScopeType, "too_broad", err != nil)
	fd.Ref, fd.Review = req.Ref, err != nil
	_ = formTmpl.Execute(w, fd)
}

func firstMail(c *Config) string {
	for _, ct := range c.Contacts {
		if strings.HasPrefix(ct, "mailto:") {
			return strings.TrimPrefix(ct, "mailto:")
		}
	}
	return "us"
}

var funcs = template.FuncMap{"mail": func(s string) string { return strings.TrimPrefix(s, "mailto:") },
	"isMail": func(s string) bool { return strings.HasPrefix(s, "mailto:") }}

const style = `<style>body{font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem;color:#191919}table{border-collapse:collapse}td,th{padding:.2rem .8rem .2rem 0;text-align:left}code{font-size:.9em}.note{background:#f5f5f3;padding:.6rem 1rem}label{display:block;margin-top:.8rem}input,select,textarea{font:inherit;width:100%;max-width:32rem}</style>`

var pageTmpl = template.Must(template.New("page").Funcs(funcs).Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{{.C.Organisation}} scanners</title>` + style + `</head><body>
<h1>{{.C.Organisation}} measurement scanners</h1>
<p>{{.C.Description}}</p>
<h2>What a probe does</h2>
<p>A probe opens a TLS connection to a public HTTPS endpoint, completes the handshake to see which key-exchange group the server chooses and which certificate chain it sends, and closes the connection. It sends no application data, attempts no login and changes nothing. It contacts each address and port at most {{.C.RatePerTarget}}. It never contacts private or reserved address ranges.</p>
<p>We measure this to tell organisations whether their suppliers are ready for post-quantum cryptography and for browser changes to certificate rules. Our method is published at <a href="{{.C.MethodURL}}">{{.C.MethodURL}}</a>.</p>
<h2>Stop scanning of your systems</h2>
<p><a href="/opt-out">Use the opt-out form</a>. A request takes effect within minutes and always within one business day.{{range .C.Contacts}}{{if isMail .}} You can also email <a href="{{.}}">{{mail .}}</a>.{{end}}{{end}}</p>
<h2>Our source addresses</h2>
<p>Every address has forward-confirmed reverse DNS to a name under <code>{{.C.ScannerZone}}</code>, and each name serves our <a href="/.well-known/probing.txt">probe description file</a> (RFC 9511). Machine-readable lists: <a href="/ips.txt">ips.txt</a>, <a href="/ips.json">ips.json</a>.</p>
<table><tr><th>Address</th><th>Name</th><th>Region</th></tr>{{range .Addrs}}<tr><td><code>{{.IP}}</code></td><td><code>{{.Name}}</code></td><td>{{.Region}}</td></tr>{{end}}</table>
</body></html>`))

var formTmpl = template.Must(template.New("form").Funcs(funcs).Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Opt out of {{.C.Organisation}} scanning</title>` + style + `</head><body>
<h1>Opt out of scanning</h1>
{{if .Ref}}<p class="note">Thank you. Your reference is <strong>{{.Ref}}</strong>.{{if .Review}} This scope is very broad, so a person will review it within one business day before it applies; we will email you.{{else}} The scope is added to our deny list within minutes, and always within one business day.{{end}}</p><p><a href="/">Back to the scanner page</a></p>
{{else}}{{if .Message}}<p class="note">{{.Message}}</p>{{end}}
<p>Tell us what not to scan. We apply requests at once, before checking them, and review them during business hours.</p>
<form method="post" action="/opt-out">
<label>Scope type <select name="scope_type">
<option value="domain"{{if eq .ScopeType "domain"}} selected{{end}}>Domain and everything below it</option>
<option value="host"{{if eq .ScopeType "host"}} selected{{end}}>One host name</option>
<option value="prefix"{{if eq .ScopeType "prefix"}} selected{{end}}>IP address or prefix</option></select></label>
<label>Scope <input name="scope" required maxlength="253" value="{{.Scope}}" placeholder="example.com or 203.0.113.0/24"></label>
<label>Your email address <input name="email" type="email" required maxlength="254" value="{{.Email}}"></label>
<label>Note (optional) <textarea name="note" rows="3" maxlength="1000">{{.Note}}</textarea></label>
<p><button type="submit">Stop scanning this scope</button></p>
</form>{{end}}
</body></html>`))
