package validation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func chromePath(t *testing.T) string {
	t.Helper()
	for _, n := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"} {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	if os.Getenv("PQR_REQUIRE_CHROME") != "" {
		t.Fatal("Chrome not found and PQR_REQUIRE_CHROME is set")
	}
	t.Skip("Chrome not installed")
	return ""
}

// The harness loads pages in headless Chrome through the DevTools
// protocol: a certificate Chrome does not trust fails with a certificate
// error; a page that loads, loads; the served chain is recorded and
// classified; a Chrome older than required is refused.
func TestV6Harness(t *testing.T) {
	path := chromePath(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c, err := StartChrome(ctx, path, true) // tests may run as root, where Chrome's sandbox cannot start
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	product, err := CheckChrome(ctx, c, 0)
	if err != nil || !strings.Contains(product, "Chrome") {
		t.Fatalf("%q %v", product, err)
	}
	if _, err := CheckChrome(ctx, c, 9999); err == nil || !strings.Contains(err.Error(), "older than Chrome 9999") {
		t.Errorf("an old Chrome was not refused: %v", err)
	}
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<p>untrusted</p>") }))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<p>fine</p>") }))
	defer good.Close()
	var classified []string
	r := &V6Runner{Chrome: c, Product: product, Region: "test-1", Timeout: 20 * time.Second,
		DialTLS: func(ctx context.Context, host string, port int) (*tls.Conn, error) {
			d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec
			conn, err := d.DialContext(ctx, "tcp", bad.Listener.Addr().String())
			if err != nil {
				return nil, err
			}
			return conn.(*tls.Conn), nil
		},
		Classify: func(_ context.Context, host string, chain []*x509.Certificate) string {
			classified = append(classified, fmt.Sprintf("%s:%d", host, len(chain)))
			if host == "bad.test" {
				return "B"
			}
			return "A"
		},
		URL: func(host string, _ int) string {
			if host == "bad.test" {
				return bad.URL + "/"
			}
			return good.URL + "/"
		}}
	rb := r.One(ctx, V6Endpoint{Host: "bad.test", Port: 443, Class: "B"})
	if rb.Load.OK || !rb.Load.Cert || !strings.HasPrefix(rb.Load.Error, "net::ERR_CERT_") || len(rb.Served) != 1 || rb.ClassToday != "B" {
		t.Errorf("untrusted: %+v", rb)
	}
	rg := r.One(ctx, V6Endpoint{Host: "good.test", Port: 443, Class: "A", Control: true})
	if !rg.Load.OK || rg.Load.Cert {
		t.Errorf("loads: %+v", rg)
	}
	// Nothing listens here: a network error, not a certificate one.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := "http://" + l.Addr().String() + "/"
	l.Close()
	r.URL = func(string, int) string { return dead }
	rd := r.One(ctx, V6Endpoint{Host: "dead.test", Port: 443, Class: "C"})
	if rd.Load.OK || rd.Load.Cert || rd.Load.Error == "" {
		t.Errorf("dead: %+v", rd)
	}
	if len(classified) != 3 {
		t.Errorf("classified %v", classified)
	}
}

// The analysis: precision and recall against Chrome, remediation and
// class D, with Wilson intervals and the small-sample note.
func TestV6Analysis(t *testing.T) {
	f := &V6Frozen{Format: V6Format}
	var res []V6Result
	add := func(host, class string, control bool, today string, load Load) {
		f.Endpoints = append(f.Endpoints, V6Endpoint{Host: host, Port: 443, Class: class, Predicted: predicted(class), Control: control})
		res = append(res, V6Result{Host: host, Region: "eu", ClassToday: today, Load: load, Chrome: "HeadlessChrome/166.0"})
	}
	fail, ok := Load{Cert: true, Error: "net::ERR_CERT_AUTHORITY_INVALID"}, Load{OK: true}
	for i := 0; i < 90; i++ {
		add(fmt.Sprintf("b%02d", i), "B", false, "B", fail) // flagged, still failing, detected
	}
	for i := 0; i < 8; i++ {
		add(fmt.Sprintf("r%02d", i), "C", false, "A", ok) // remediated since the freeze
	}
	add("fp", "B", false, "B", ok)  // detected, but Chrome loads it
	add("fn", "A", true, "A", fail) // missed
	add("d1", "D", false, "D", ok)  // class D, loaded
	add("net", "B", false, "B", Load{Error: "net::ERR_CONNECTION_REFUSED"})
	for i := 0; i < 50; i++ {
		add(fmt.Sprintf("a%02d", i), "A", true, "A", ok)
	}
	r := AnalyseV6(f, res, "eu")
	if r.Other != 1 || r.TP != 90 || r.FP != 2 || r.FN != 1 || r.Measured != 151 {
		t.Fatalf("%+v", r)
	}
	if r.Precision.K != 90 || r.Precision.N != 92 || r.Recall.N != 91 || !r.Precision.Small || r.Precision.Lo >= r.Precision.P {
		t.Errorf("%+v %+v", r.Precision, r.Recall)
	}
	if r.Remediated.K != 10 || r.Remediated.N != 100 || r.ClassD["loaded"] != 1 {
		t.Errorf("%+v %v", r.Remediated, r.ClassD)
	}
	md := r.Markdown()
	for _, want := range []string{"precision", "90 of 92", "too small to show 95%", "1 loaded, 0 failed", "HeadlessChrome/166.0"} {
		if !strings.Contains(md, want) {
			t.Errorf("no %q in\n%s", want, md)
		}
	}
	b := f.FrozenBytes()
	if Digest(b) != Digest(f.FrozenBytes()) || len(Digest(b)) != 64 {
		t.Error("the frozen file does not digest stably")
	}
}

// The freeze: classes B, C and D, a control sample of A no larger than
// them, each endpoint once, the monitored checks labelled; the same inputs
// freeze to the same bytes.
func TestV6Freeze(t *testing.T) {
	su, app := seed(t)
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	checks := []string{"0c000000-0000-4000-8000-000000000001", "0c000000-0000-4000-8000-000000000002"}
	for i, id := range checks {
		x(`INSERT INTO free_check (id, email, email_domain, source_net, state, verify_hash, status_hash) VALUES ($1, 'x@y.example', 'y.example', '192.0.2.0/24', 'delivered', $2, $2)`,
			id, []byte{byte(i), 1})
	}
	n := 0
	ep := func(check, host, class, status string) {
		n++
		x(`INSERT INTO endpoint (check_id, host, source, score, addrs, line_no, domain, class, status) VALUES ($1, $2, 'typed', 1, '{192.0.2.1}', $3, 'y.example', $4, $5)`,
			check, host, n, class, status)
	}
	for i, c := range []string{"B", "C", "D", "E"} {
		ep(checks[0], fmt.Sprintf("m%d.example.com", i), c, "measured")
	}
	ep(checks[0], "review.example.com", "B", "review")
	for i := 0; i < 10; i++ {
		ep(checks[1], fmt.Sprintf("a%d.example.com", i), "A", "measured")
	}
	ep(checks[1], "m0.example.com", "B", "measured") // already in the monitored check
	now := time.Date(2027, 2, 12, 17, 0, 0, 0, time.UTC)
	f, err := FreezeV6(context.Background(), app, checks, map[string]bool{checks[0]: true}, "v6-seed", now)
	if err != nil {
		t.Fatal(err)
	}
	var flagged, controls int
	for _, e := range f.Endpoints {
		if e.Control {
			controls++
			if e.Class != "A" || e.Predicted != "load" || e.Source != "free-check" {
				t.Errorf("%+v", e)
			}
		} else {
			flagged++
			if e.Source != "monitored" {
				t.Errorf("%+v", e)
			}
		}
	}
	if flagged != 3 || controls != 3 {
		t.Errorf("%d flagged and %d controls: %+v", flagged, controls, f.Endpoints)
	}
	again, _ := FreezeV6(context.Background(), app, checks, map[string]bool{checks[0]: true}, "v6-seed", now)
	if Digest(f.FrozenBytes()) != Digest(again.FrozenBytes()) {
		t.Error("the freeze does not reproduce")
	}
}

// TestDated is Stage 5's weekly check, run on the lab: the control chain
// loads (the lab's roots are trusted), the affected chain's outcome is
// recorded, and an expectation it does not meet is a change.
func TestDated(t *testing.T) {
	path := chromePath(t)
	if _, err := exec.LookPath("certutil"); err != nil {
		if os.Getenv("PQR_REQUIRE_CHROME") != "" {
			t.Fatal("certutil (libnss3-tools) not found")
		}
		t.Skip("certutil not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	now := time.Now()
	rs, err := RunDated(ctx, path, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].Rule != "chrome-p256-ca" || rs[0].Control != "loads" || rs[0].Affected == "" || rs[0].Changed {
		t.Fatalf("%+v", rs)
	}
	t.Logf("%s, %s its date: control %s; affected chain %s (%s)", rs[0].Chrome, rs[0].Phase, rs[0].Control, rs[0].Affected, rs[0].AffectErr)
	other := DatedOutcome("refused")
	if rs[0].Affected == "refused" {
		other = "loads"
	}
	rs, err = RunDated(ctx, path, DatedExpect{"chrome-p256-ca": {rs[0].Phase: other}}, now)
	if err != nil || !rs[0].Changed {
		t.Errorf("a different outcome was not a change: %+v %v", rs, err)
	}
}
