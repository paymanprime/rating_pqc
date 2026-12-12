package site

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/freecheck"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

type memMail struct {
	mu   sync.Mutex
	sent []report.Email
}

func (m *memMail) Send(_ context.Context, _ string, e report.Email, _ map[string]string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, e)
	return "id", nil
}

type memObjects map[string][]byte

func (m memObjects) Get(_ context.Context, k string) ([]byte, error) {
	if b, ok := m[k]; ok {
		return b, nil
	}
	return nil, awsapi.ErrNotFound
}
func (m memObjects) Put(_ context.Context, k, _ string, b []byte) error { m[k] = b; return nil }
func (m memObjects) Delete(_ context.Context, k string) error           { delete(m, k); return nil }

// siteverify fakes Cloudflare: "good-N" passes once, then is a duplicate.
type siteverify struct {
	mu   sync.Mutex
	used map[string]bool
	down bool
}

func (s *siteverify) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	tok := r.PostFormValue("response")
	switch {
	case r.PostFormValue("secret") != "secret":
		fmt.Fprint(w, `{"success":false,"error-codes":["invalid-input-secret"]}`)
	case s.used[tok]:
		fmt.Fprint(w, `{"success":false,"error-codes":["timeout-or-duplicate"]}`)
	case strings.HasPrefix(tok, "good"):
		s.used[tok] = true
		fmt.Fprint(w, `{"success":true,"hostname":"pqr.example"}`)
	default:
		fmt.Fprint(w, `{"success":false,"error-codes":["invalid-input-response"]}`)
	}
}

type env struct {
	t       *testing.T
	srv     *httptest.Server
	s       *Server
	d       *freecheck.Deps
	mail    *memMail
	sv      *siteverify
	reports memObjects
	metrics map[string]float64
}

func newEnv(t *testing.T) *env {
	db, _ := storetest.Roles(t, storetest.New(t)) // as in production: pqr_app
	e := &env{t: t, mail: &memMail{}, sv: &siteverify{used: map[string]bool{}}, reports: memObjects{}, metrics: map[string]float64{}}
	svSrv := httptest.NewServer(e.sv)
	t.Cleanup(svSrv.Close)
	var mu sync.Mutex
	e.d = &freecheck.Deps{DB: db, Mail: e.mail, Reports: e.reports, TokenKey: []byte("0123456789abcdef0123456789abcdef"), BaseURL: "https://pqr.example",
		Metrics: func(_ context.Context, n string, v float64) { mu.Lock(); e.metrics[n] += v; mu.Unlock() }}
	ec := EmailChecker{
		LookupMX: func(_ context.Context, d string) ([]*net.MX, error) {
			switch d {
			case "nomail.example":
				return []*net.MX{{Host: "."}}, nil
			case "gone.example":
				return nil, errors.New("no such host")
			}
			return []*net.MX{{Host: "mx." + d}}, nil
		},
		LookupHost: func(_ context.Context, h string) ([]string, error) { return nil, errors.New("no such host") },
	}
	s, err := New(Config{BaseURL: "https://pqr.example", SiteKey: "site-key", CSRFKey: bytes.Repeat([]byte("k"), 32), Insecure: true, ScannerInfo: "https://scan.pqr.example/"},
		e.d, &Turnstile{Secret: "secret", Hostname: "pqr.example", URL: svSrv.URL}, ec, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.limiter = newIPLimiter(1000, time.Minute) // every test request comes from loopback
	e.s = s
	e.srv = httptest.NewServer(s.Handler())
	t.Cleanup(e.srv.Close)
	if err := freecheck.SetFlag(context.Background(), db, freecheck.FlagPublic, true, "test", "open for tests"); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) client() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (e *env) get(c *http.Client, path string) (*http.Response, string) {
	resp, err := c.Get(e.srv.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func (e *env) post(c *http.Client, path string, form url.Values, origin string) (*http.Response, string) {
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func (e *env) count(q string, args ...any) int {
	var n int
	if err := e.d.DB.QueryRow(q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) submit(c *http.Client, email, names, token string) (*http.Response, string) {
	_, page := e.get(c, "/")
	m := csrfRE.FindStringSubmatch(page)
	if m == nil {
		e.t.Fatal("no CSRF token on the form")
	}
	return e.post(c, "/check", url.Values{"csrf": {m[1]}, "email": {email}, "names": {names}, "terms": {"yes"}, "cf-turnstile-response": {token}}, "https://pqr.example")
}

var verifyRE = regexp.MustCompile(`/verify/([A-Za-z0-9_-]{43})`)

func TestHeaders(t *testing.T) {
	e := newEnv(t)
	resp, body := e.get(e.client(), "/")
	h := resp.Header
	if !strings.Contains(h.Get("Content-Security-Policy"), "script-src https://challenges.cloudflare.com") || h.Get("Strict-Transport-Security") == "" ||
		h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("form headers: %v", h)
	}
	if !strings.Contains(body, `data-sitekey="site-key"`) {
		t.Error("no Turnstile widget")
	}
	resp, _ = e.get(e.client(), "/method")
	if csp := resp.Header.Get("Content-Security-Policy"); strings.Contains(csp, "script-src") || !strings.HasPrefix(csp, "default-src 'none'") {
		t.Errorf("method page CSP %q", csp)
	}
	if resp, _ := e.get(e.client(), "/nowhere"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown path: %d", resp.StatusCode)
	}
}

// TestSubmitAndVerify is T-01 and T-02 through the web layer.
func TestSubmitAndVerify(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	var names strings.Builder
	names.WriteString("127.0.0.1\n*.example.com\nco.uk\n")
	for i := 1; i <= 51; i++ {
		fmt.Fprintf(&names, "supplier%d.com\n", i)
	}
	resp, body := e.submit(c, "buyer@bank.example", names.String(), "good-1")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Check your email") {
		t.Fatalf("submit: %d %s", resp.StatusCode, body)
	}
	for _, want := range []string{"IP addresses are not accepted", "wildcards are not accepted", "public suffix", "a check takes at most 50 names"} {
		if !strings.Contains(body, want) {
			t.Errorf("refusal reason %q not shown", want)
		}
	}
	if e.count(`SELECT count(*) FROM check_line WHERE kind <> 'rejected'`) != 50 || e.count(`SELECT count(*) FROM job`) != 0 {
		t.Fatal("wrong lines or a job before verification")
	}
	m := verifyRE.FindStringSubmatch(e.mail.sent[0].Text)
	if m == nil || strings.Contains(e.mail.sent[0].Text, "supplier1.com") {
		t.Fatalf("verification email: %q", e.mail.sent[0].Text)
	}
	// A mail scanner follows the link: nothing starts.
	scanner := &http.Client{}
	resp, page := e.get(scanner, "/verify/"+m[1])
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "Start the check") || e.count(`SELECT count(*) FROM job`) != 0 ||
		e.count(`SELECT count(*) FROM free_check WHERE state = 'submitted'`) != 1 {
		t.Fatal("GET /verify changed state")
	}
	// The scanner cannot POST without the browser's cookie.
	if resp, _ := e.post(scanner, "/verify/"+m[1], url.Values{"csrf": {csrfRE.FindStringSubmatch(page)[1]}}, ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without the cookie: %d", resp.StatusCode)
	}
	// The requester presses the button.
	_, page = e.get(c, "/verify/"+m[1])
	resp, _ = e.post(c, "/verify/"+m[1], url.Values{"csrf": {csrfRE.FindStringSubmatch(page)[1]}}, "https://pqr.example")
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/status/") || e.count(`SELECT count(*) FROM job WHERE kind = 'plan_discovery'`) != 1 {
		t.Fatalf("verify: %d %q", resp.StatusCode, loc)
	}
	resp, page = e.get(c, loc)
	if resp.StatusCode != http.StatusOK || strings.Contains(page, "supplier1.com") || resp.Header.Get("Refresh") != "30" {
		t.Fatalf("status page: %d", resp.StatusCode)
	}
	// Reuse is refused.
	_, page = e.get(c, "/verify/"+m[1])
	if resp, body := e.post(c, "/verify/"+m[1], url.Values{"csrf": {csrfRE.FindStringSubmatch(page)[1]}}, ""); resp.StatusCode != http.StatusGone || !strings.Contains(body, "already been used") {
		t.Fatalf("reuse: %d", resp.StatusCode)
	}
	// A link used after 24 hours is refused.
	c2 := e.client()
	e.submit(c2, "other@bank.example", "acme.com", "good-2")
	m2 := verifyRE.FindStringSubmatch(e.mail.sent[1].Text)
	e.d.DB.Exec(`UPDATE free_check SET created_at = now() - interval '25 hours' WHERE email = 'other@bank.example'`)
	_, page = e.get(c2, "/verify/"+m2[1])
	if resp, body := e.post(c2, "/verify/"+m2[1], url.Values{"csrf": {csrfRE.FindStringSubmatch(page)[1]}}, ""); resp.StatusCode != http.StatusGone || !strings.Contains(body, "expired") {
		t.Fatalf("late use: %d", resp.StatusCode)
	}
}

// TestAbuse is part of T-15: a replayed Turnstile token, Siteverify down,
// a missing or forged CSRF token, a foreign Origin, and email refusals.
func TestAbuse(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	if resp, _ := e.submit(c, "a@bank.example", "acme.com", "good-x"); resp.StatusCode != http.StatusOK {
		t.Fatalf("first: %d", resp.StatusCode)
	}
	e.d.DB.Exec(`UPDATE free_check SET state = 'verified'`)
	if resp, body := e.submit(c, "b@bank.example", "acme.com", "good-x"); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "bot check did not pass") {
		t.Fatalf("replayed token: %d", resp.StatusCode)
	}
	e.sv.down = true
	if resp, body := e.submit(c, "b@bank.example", "acme.com", "good-y"); resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "cannot accept checks just now") {
		t.Fatalf("Siteverify down: %d", resp.StatusCode)
	}
	e.sv.down = false
	if e.metrics["SiteverifyErrors"] != 1 || e.metrics["SiteverifyRequests"] != 3 {
		t.Errorf("metrics %v", e.metrics)
	}
	form := url.Values{"email": {"b@bank.example"}, "names": {"acme.com"}, "terms": {"yes"}, "cf-turnstile-response": {"good-z"}}
	if resp, _ := e.post(c, "/check", form, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("no CSRF token: %d", resp.StatusCode)
	}
	form.Set("csrf", "forged")
	if resp, _ := e.post(c, "/check", form, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("forged CSRF token: %d", resp.StatusCode)
	}
	_, page := e.get(c, "/")
	form.Set("csrf", csrfRE.FindStringSubmatch(page)[1])
	if resp, _ := e.post(c, "/check", form, "https://evil.example"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("foreign Origin: %d", resp.StatusCode)
	}
	for email, want := range map[string]string{"x@gmail.com": "work email", "x@yahoo.co.uk": "work email", "x@mailinator.com": "work email",
		"x@nomail.example": "mail servers", "x@gone.example": "mail servers", "Bob <x@bank.example>": "one email address", "x@@bank": "one email address"} {
		if resp, body := e.submit(c, email, "acme.com", "good-"+email); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Errorf("%s: %d, want %q", email, resp.StatusCode, want)
		}
	}
	// The preview: closed to domains not on the allowlist.
	freecheck.SetFlag(context.Background(), e.d.DB, freecheck.FlagPublic, false, "test", "preview")
	if resp, body := e.submit(e.client(), "c@stranger.example", "acme.com", "good-p1"); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "invited") {
		t.Fatalf("preview, not invited: %d", resp.StatusCode)
	}
	freecheck.SetFlag(context.Background(), e.d.DB, freecheck.FlagAllowlist, []string{"invited.example"}, "test", "preview")
	if resp, _ := e.submit(e.client(), "c@invited.example", "acme.com", "good-p2"); resp.StatusCode != http.StatusOK {
		t.Fatalf("preview, invited: %d", resp.StatusCode)
	}
	if e.count(`SELECT count(*) FROM flag_change`) != 3 {
		t.Error("flag changes not recorded")
	}
	// The per-address limit: ten POSTs a minute.
	e.s.limiter = newIPLimiter(10, time.Minute)
	codes := map[int]int{}
	for i := 0; i < 11; i++ {
		resp, _ := e.submit(c, "x@gmail.com", "acme.com", fmt.Sprintf("good-rl%d", i))
		codes[resp.StatusCode]++
	}
	if codes[http.StatusTooManyRequests] != 1 {
		t.Errorf("rate limit: %v", codes)
	}
}

func TestReportLinks(t *testing.T) {
	e := newEnv(t)
	id := "6f1c2a90-1b2c-4d3e-8f00-123456789abc"
	tok := e.d.ReportToken(id)
	_, err := e.d.DB.Exec(`INSERT INTO free_check (id, email, email_domain, source_net, state, verify_hash, status_hash, report_hash, report_expires_at, delivered_at)
		VALUES ($1, 'a@b.example', 'b.example', '198.51.100.0/24', 'delivered', '\x01', '\x02', $2, now() + interval '7 days', now())`, id, freecheck.Hash(tok))
	if err != nil {
		t.Fatal(err)
	}
	e.reports[freecheck.ReportKey(id, report.NameHTML)] = []byte("<html>report</html>")
	e.reports[freecheck.ReportKey(id, report.NameCSV)] = []byte("supplier,host\r\n")
	c := e.client()
	resp, body := e.get(c, "/r/"+tok)
	if resp.StatusCode != http.StatusOK || body != "<html>report</html>" || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Robots-Tag") == "" {
		t.Fatalf("page: %d %v", resp.StatusCode, resp.Header)
	}
	for _, p := range []string{"/r/" + tok + ".csv", "/r/" + tok + "?download=csv"} {
		resp, _ := e.get(c, p)
		if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Disposition"), "attachment") {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	if resp, _ := e.get(c, "/r/"+tok+".pdf"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("missing file: %d", resp.StatusCode)
	}
	if resp, _ := e.get(c, "/r/"+strings.Repeat("A", 43)); resp.StatusCode != http.StatusNotFound {
		t.Errorf("guessed token: %d", resp.StatusCode)
	}
	e.d.DB.Exec(`UPDATE free_check SET report_expires_at = now() - interval '1 second'`)
	if resp, _ := e.get(c, "/r/"+tok); resp.StatusCode != http.StatusNotFound {
		t.Errorf("after seven days: %d", resp.StatusCode)
	}
}

func TestProxyProtocol(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	pl := &ProxyListener{Listener: ln, Required: true, Timeout: 300 * time.Millisecond}
	defer pl.Close()
	got := make(chan string, 4)
	go func() {
		for {
			c, err := pl.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 5)
				_, err := io.ReadFull(c, buf)
				got <- fmt.Sprintf("%s %s %v", c.RemoteAddr(), buf, err != nil)
			}(c)
		}
	}()
	send := func(b []byte) {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write(b)
		time.Sleep(50 * time.Millisecond)
	}
	// A slow client that never sends a header does not hold up the others.
	slow, _ := net.Dial("tcp", ln.Addr().String())
	defer slow.Close()
	send(append(ProxyHeader(netip.MustParseAddrPort("203.0.113.7:51000"), netip.MustParseAddrPort("10.0.0.5:8443")), "hello"...))
	if r := <-got; r != "203.0.113.7:51000 hello false" {
		t.Errorf("v4: %s", r)
	}
	send(append(ProxyHeader(netip.MustParseAddrPort("[2001:db8::7]:51000"), netip.MustParseAddrPort("[2001:db8::1]:8443")), "hello"...))
	if r := <-got; !strings.HasPrefix(r, "[2001:db8::7]:51000 hello") {
		t.Errorf("v6: %s", r)
	}
	local := append([]byte{}, ppSignature...)
	local = append(local, 0x20, 0x00, 0, 0)
	send(append(local, "hello"...))
	if r := <-got; !strings.HasPrefix(r, "127.0.0.1:") {
		t.Errorf("LOCAL: %s", r)
	}
	send([]byte("hello, no header"))
	if r := <-got; !strings.HasSuffix(r, "true") {
		t.Errorf("no header: %s", r)
	}
}

// TestMethodPageFollowsTheFlag: the method page lists R0.1's hellos and
// their sizes only while probe_set_r01 is on.
func TestMethodPageFollowsTheFlag(t *testing.T) {
	e := newEnv(t)
	_, off := e.get(e.client(), "/method")
	if strings.Contains(off, "P4-H1") || !strings.Contains(off, "only complete TLS handshakes") {
		t.Error("R0.1's hellos described with the flag off")
	}
	if err := freecheck.SetFlag(context.Background(), e.d.DB, freecheck.FlagProbeSetR01, true, "test", "R0.1"); err != nil {
		t.Fatal(err)
	}
	_, on := e.get(e.client(), "/method")
	for _, want := range []string{"P4-H1", "P6-LC", "P6-draft", "2048", "+ length of the name", "closes the connection after the server's first reply", "At most nine connections"} {
		if !strings.Contains(on, want) {
			t.Errorf("method page with the flag on lacks %q", want)
		}
	}
}

// TestSecurityTxt: the policy page and RFC 9116's file, which names the
// contact, the policy and its own canonical address.
func TestSecurityTxt(t *testing.T) {
	s, err := New(Config{BaseURL: "https://pqr.example", CSRFKey: bytes.Repeat([]byte("k"), 32), ScannerInfo: "https://scan.pqr.example/"}, nil, nil, EmailChecker{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/security.txt", nil))
	body := w.Body.String()
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("%d %q", w.Code, w.Header().Get("Content-Type"))
	}
	base := strings.TrimSuffix(s.Cfg.BaseURL, "/")
	for _, f := range []string{"Contact: mailto:security@", "Expires: " + SecurityTxtExpires.Format(time.RFC3339), "Policy: " + base + "/security", "Canonical: " + base + "/.well-known/security.txt"} {
		if !strings.Contains(body, f) {
			t.Errorf("security.txt lacks %q:\n%s", f, body)
		}
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/security", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Out of scope") || !strings.Contains(w.Body.String(), "mailto:security@") {
		t.Errorf("/security: %d", w.Code)
	}
}

// TestSecurityTxtExpiry fails 60 days before security.txt expires, so the
// policy is reviewed and the date moved before the file goes stale.
func TestSecurityTxtExpiry(t *testing.T) {
	if left := time.Until(SecurityTxtExpires); left < 60*24*time.Hour {
		t.Errorf("security.txt expires on %s: review docs/policy/bug-bounty.md and move SecurityTxtExpires (less than a year ahead)", SecurityTxtExpires.Format(time.DateOnly))
	}
	if time.Until(SecurityTxtExpires) > 366*24*time.Hour {
		t.Errorf("security.txt's Expires is more than a year ahead (RFC 9116)")
	}
}

// TestDeepHealth (Stage 6, A-1): up through the database.
func TestDeepHealth(t *testing.T) {
	e := newEnv(t)
	resp, body := e.get(e.client(), "/healthz/deep")
	if resp.StatusCode != http.StatusOK || body != "ok\n" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}
