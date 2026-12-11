package responder

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/optout"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
)

type memQueue struct {
	mu   sync.Mutex
	msgs []string
	fail bool
}

func (q *memQueue) Send(_ context.Context, b string) (string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.fail {
		return "", io.ErrUnexpectedEOF
	}
	q.msgs = append(q.msgs, b)
	return "id", nil
}

func testConfig(t *testing.T) *Config {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/scanner/scanner.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	c.Addresses = []Address{
		{Name: "p01.use1." + c.ScannerZone, IP: "192.0.2.11", Region: "us-east-1", InUse: true},
		{Name: "p02.use1." + c.ScannerZone, IP: "192.0.2.12", Region: "us-east-1"},
		{Name: "p01.usw2." + c.ScannerZone, IP: "192.0.2.21", Region: "us-west-2", InUse: true},
	}
	return &c
}

func get(t *testing.T, h http.Handler, host, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "https://"+host+path, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// A-11: the probe description file on every name, with the required fields,
// differing only in Canonical.
func TestProbingTxt(t *testing.T) {
	c := testConfig(t)
	if err := c.Validate(time.Now()); err != nil {
		t.Fatal(err)
	}
	h := NewServer(c, &memQueue{}, nil).HTTPS()
	var bodies []string
	for _, n := range c.Names() {
		w := get(t, h, n, "/.well-known/probing.txt")
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
			t.Fatalf("%s: %d", n, w.Code)
		}
		body := w.Body.String()
		for _, f := range []string{"Description: ", "Contact: mailto:", "Expires: ", "Preferred-Languages: ", "Canonical: https://" + n + "/.well-known/probing.txt"} {
			if !strings.Contains(body, f) {
				t.Errorf("%s: missing %q", n, f)
			}
		}
		bodies = append(bodies, strings.Split(body, "Canonical:")[0])
	}
	for _, b := range bodies[1:] {
		if b != bodies[0] {
			t.Error("files differ in more than Canonical")
		}
	}
	if w := get(t, h, "unknown.example", "/.well-known/probing.txt"); w.Code != 404 {
		t.Errorf("unknown host: %d", w.Code)
	}
	if w := get(t, h, "192.0.2.11", "/"); w.Code != 404 {
		t.Errorf("IP literal host: %d", w.Code)
	}
}

func TestListsAndPage(t *testing.T) {
	c := testConfig(t)
	h := NewServer(c, &memQueue{}, nil).HTTPS()
	if w := get(t, h, c.ScannerZone, "/ips.txt"); !strings.Contains(w.Body.String(), "192.0.2.12\n") {
		t.Errorf("ips.txt: %s", w.Body)
	}
	var j struct{ Groups []struct{ IPv4 []string } }
	w := get(t, h, c.ScannerZone, "/ips.json")
	if err := json.Unmarshal(w.Body.Bytes(), &j); err != nil || len(j.Groups) != 2 || len(j.Groups[0].IPv4) != 3 {
		t.Fatalf("ips.json %v %s", err, w.Body)
	}
	w = get(t, h, "p01.use1."+c.ScannerZone, "/")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "192.0.2.21") || w.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("page %d", w.Code)
	}
	r := httptest.NewRequest("GET", "http://p01.use1."+c.ScannerZone+"/x?y=1", nil)
	rw := httptest.NewRecorder()
	NewServer(c, nil, nil).HTTP().ServeHTTP(rw, r)
	if rw.Code != 301 || rw.Header().Get("Location") != "https://p01.use1."+c.ScannerZone+"/x?y=1" {
		t.Errorf("redirect %d %s", rw.Code, rw.Header().Get("Location"))
	}
}

func post(h http.Handler, host string, form url.Values, remote string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "https://"+host+"/opt-out", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// A-13 (first half): the form puts a valid request on the queue at once.
func TestOptOutForm(t *testing.T) {
	c := testConfig(t)
	q := &memQueue{}
	h := NewServer(c, q, nil).HTTPS()
	start := time.Now()
	w := post(h, c.ScannerZone, url.Values{"scope_type": {"domain"}, "scope": {"Example.ORG"}, "email": {"it@example.org"}, "note": {"please"}}, "198.51.100.1:5555")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Your reference is") || len(q.msgs) != 1 {
		t.Fatalf("post: %d %s", w.Code, w.Body)
	}
	if time.Since(start) > 5*time.Second {
		t.Error("queue message took more than 5 seconds")
	}
	var req optout.Request
	if err := json.Unmarshal([]byte(q.msgs[0]), &req); err != nil || req.Scope != "example.org" || req.Via != c.ScannerZone || req.Email != "it@example.org" {
		t.Fatalf("queued %v %+v", err, req)
	}
	// Too broad: queued, and the requester is told a person reviews it.
	w = post(h, c.ScannerZone, url.Values{"scope_type": {"prefix"}, "scope": {"8.0.0.0/8"}, "email": {"it@example.org"}}, "198.51.100.1:5555")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "a person will review it") || len(q.msgs) != 2 {
		t.Fatalf("broad: %d", w.Code)
	}
	// Invalid: re-rendered with a message, nothing queued.
	w = post(h, c.ScannerZone, url.Values{"scope_type": {"host"}, "scope": {"not valid"}, "email": {"it@example.org"}}, "198.51.100.1:5555")
	if w.Code != 400 || len(q.msgs) != 2 {
		t.Fatalf("invalid: %d", w.Code)
	}
	// Oversized bodies are refused.
	w = post(h, c.ScannerZone, url.Values{"scope_type": {"host"}, "scope": {"a.example.com"}, "email": {"it@example.org"}, "note": {strings.Repeat("x", 5000)}}, "198.51.100.2:5555")
	if w.Code != 413 {
		t.Fatalf("oversized: %d", w.Code)
	}
	// Ten an hour per source address.
	for i := 0; i < 20; i++ {
		w = post(h, c.ScannerZone, url.Values{"scope_type": {"host"}, "scope": {"a.example.com"}, "email": {"it@example.org"}}, "198.51.100.9:1")
	}
	if w.Code != 429 {
		t.Fatalf("rate limit: %d", w.Code)
	}
	// Queue down: the requester is told to email us.
	q.fail = true
	w = post(h, c.ScannerZone, url.Values{"scope_type": {"host"}, "scope": {"b.example.com"}, "email": {"it@example.org"}}, "198.51.100.3:1")
	if w.Code != 503 || !strings.Contains(w.Body.String(), "@") {
		t.Fatalf("queue down: %d", w.Code)
	}
}

// selfSigned makes a CA and a leaf for names, with the given key curves.
func selfSigned(t *testing.T, names []string, caCurve, leafCurve elliptic.Curve) (chainPEM, keyPEM []byte, pool *x509.CertPool) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(caCurve, rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(leafCurve, rand.Reader)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	chainPEM = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	kb, _ := x509.MarshalECPrivateKey(leafKey)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	pool = x509.NewCertPool()
	pool.AddCert(ca)
	return chainPEM, keyPEM, pool
}

func writeCert(t *testing.T, chain, key []byte) string {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "fullchain.pem"), chain, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "privkey.pem"), key, 0o600)
	return dir
}

// A-12 (local form): our own listener negotiates a hybrid group with the pinned
// browser-like probe and serves a P-384 leaf from a chain with no P-256 CA key.
func TestOwnTLS(t *testing.T) {
	c := testConfig(t)
	names := c.Names()
	chain, key, pool := selfSigned(t, names, elliptic.P384(), elliptic.P384())
	r := &Reloader{Src: DirSource{writeCert(t, chain, key)}, Names: names}
	if err := r.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	srv := &http.Server{Handler: NewServer(c, &memQueue{}, nil).HTTPS(), TLSConfig: tlsconfig.ServerConfig(r.GetCertificate), ReadHeaderTimeout: 5 * time.Second}
	go srv.ServeTLS(ln, "", "")
	defer srv.Close()
	cfg := tlsconfig.P1a.ClientConfig(names[1])
	cfg.InsecureSkipVerify, cfg.RootCAs = false, pool
	conn, err := tls.Dial("tcp", ln.Addr().String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	st := conn.ConnectionState()
	conn.Close()
	if g, ok := tlsconfig.NegotiatedGroup(st); ok && g != tlsconfig.X25519MLKEM768 {
		t.Errorf("P1a negotiated %s, want X25519MLKEM768", tlsconfig.GroupName(uint16(g)))
	}
	if k := st.PeerCertificates[0].PublicKey.(*ecdsa.PublicKey); k.Curve != elliptic.P384() {
		t.Error("leaf is not P-384")
	}
	if tlsconfig.Supported(tlsconfig.SecP384r1MLKEM1024) {
		cfg := tlsconfig.P1b.ClientConfig(names[1])
		cfg.InsecureSkipVerify, cfg.RootCAs = false, pool
		conn, err := tls.Dial("tcp", ln.Addr().String(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if g, _ := tlsconfig.NegotiatedGroup(conn.ConnectionState()); g != tlsconfig.SecP384r1MLKEM1024 {
			t.Errorf("P1b negotiated %s", tlsconfig.GroupName(uint16(g)))
		}
		conn.Close()
	}
	// The served chain is refused if a CA key is P-256, or the leaf is not P-384.
	chain, key, _ = selfSigned(t, names, elliptic.P256(), elliptic.P384())
	bad := &Reloader{Src: DirSource{writeCert(t, chain, key)}, Names: names}
	if err := bad.Reload(context.Background()); err == nil || !strings.Contains(err.Error(), "P-256") {
		t.Errorf("P-256 CA accepted: %v", err)
	}
	chain, key, _ = selfSigned(t, names, elliptic.P384(), elliptic.P256())
	bad = &Reloader{Src: DirSource{writeCert(t, chain, key)}, Names: names}
	if err := bad.Reload(context.Background()); err == nil {
		t.Error("P-256 leaf accepted")
	}
	// A failed reload keeps the current certificate.
	r.Src = DirSource{t.TempDir()}
	if err := r.Reload(context.Background()); err == nil || r.NotAfter().IsZero() {
		t.Error("failed reload should keep the certificate")
	}
}
