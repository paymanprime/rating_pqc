package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/record"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
	"github.com/paymanprime/rating_pqc/verify/e4/wire"
)

func server(t *testing.T) string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sftp.example.com"},
		DNSNames: []string{"sftp.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { tls.Server(c, cfg).Handshake(); c.Close() }() //nolint:errcheck
		}
	}()
	return l.Addr().String()
}

func TestContainer(t *testing.T) {
	addr := server(t)
	challenge := strings.Repeat("ab", 32)
	var got wire.Upload
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u, err := wire.Parse(b)
		if err != nil || r.Header.Get("User-Agent") != "pqr-evidence/dev" {
			http.Error(w, "bad", 400)
			return
		}
		got = *u
		json.NewEncoder(w).Encode(wire.Result{Passed: true, Endpoint: u.TLS.Name, KEX: "X25519MLKEM768", Label: wire.Label}) //nolint:errcheck
	}))
	defer up.Close()
	http.DefaultTransport = up.Client().Transport // the test server's own certificate
	var out, errb bytes.Buffer
	code := run([]string{"tls", addr, "-name", "SFTP.example.com", "-challenge", challenge, "-upload", up.URL + "/evidence/v1/records"}, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s %s", code, out.String(), errb.String())
	}
	if got.TLS == nil || got.TLS.Name != "sftp.example.com" || got.Addr != addr || got.TLS.Challenge[0] != 0xab {
		t.Fatalf("upload %+v", got)
	}
	if !strings.Contains(out.String(), `"passed": true`) || !strings.Contains(out.String(), wire.Label) {
		t.Errorf("output %s", out.String())
	}
	// Writing to a file instead.
	f := filepath.Join(t.TempDir(), "r.json")
	out.Reset()
	if code := run([]string{"tls", addr, "-name", "sftp.example.com", "-challenge", challenge, "-out", f}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	b, _ := os.ReadFile(f)
	if _, err := wire.Parse(b); err != nil {
		t.Errorf("written record: %v", err)
	}
	// Refusals before any connection.
	for _, args := range [][]string{
		{"tls", addr, "-challenge", "abcd", "-out", f},                                       // short challenge
		{"ssh", addr, "-challenge", challenge, "-out", f},                                    // a TLS-length challenge for SSH
		{"tls", addr, "-challenge", challenge},                                               // nowhere to send it
		{"tls", addr, "-challenge", challenge, "-upload", "http://example.com/x", "-out", f}, // both
		{"tls", addr, "-challenge", challenge, "-upload", "http://example.com/evidence/v1"},  // plain http
		{"udp", addr},
	} {
		if code := run(args, io.Discard, io.Discard); code == 0 {
			t.Errorf("%v accepted", args)
		}
	}
}

// verify-record checks a record our probes kept, offline, and refuses one
// whose claim the handshake does not prove.
func TestVerifyRecord(t *testing.T) {
	addr := server(t)
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	p := &tlsprobe.Prober{Dial: func(ctx context.Context, n, a string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, n, a)
	}}
	res, capture := p.RunRecorded(context.Background(), tlsconfig.P1a, tlsprobe.Target{Addr: ap.Addr(), Port: ap.Port(), SNI: "sftp.example.com"})
	if capture == nil {
		t.Fatalf("no capture: %+v", res.Outcome)
	}
	rec := &record.Record{Target: record.Target{Host: "sftp.example.com", Addr: ap.Addr().String(), Port: int(ap.Port()), Region: "us-east-1",
		ProberVersion: "test", ObservedAt: res.StartedAt},
		Claim:    record.Claim{Group: res.CurveID, Version: res.Version, Chain: record.ChainFingerprint(res.Chain)},
		ToServer: capture.ToServer, ToClient: capture.ToClient, KeyLog: capture.KeyLog}
	b, _, err := rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	os.WriteFile(good, b, 0o600) //nolint:errcheck
	var out, errb bytes.Buffer
	if code := run([]string{"verify-record", good}, &out, &errb); code != 0 || !strings.Contains(out.String(), "verified") {
		t.Fatalf("%d %s %s", code, out.String(), errb.String())
	}
	rec.Claim.Group ^= 1
	b, _, _ = rec.Encode()
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, b, 0o600) //nolint:errcheck
	out.Reset()
	errb.Reset()
	if code := run([]string{"verify-record", bad}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "does not verify") {
		t.Fatalf("a wrong claim: %d %s %s", code, out.String(), errb.String())
	}
}
