package tlsprobe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/guard"
	"github.com/paymanprime/rating_pqc/probe/record"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tm := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "probe.test"}, DNSNames: []string{"probe.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tm, tm, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// serve runs a TLS server with cfg on loopback and returns its address.
func serve(t *testing.T, cfg *tls.Config) netip.AddrPort {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

// raw runs a plain TCP listener whose connections are handled by h.
func raw(t *testing.T, h func(net.Conn)) (netip.AddrPort, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go h(c)
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String()), &n
}

var open = &Prober{Dial: GuardedDial(func(netip.Addr) error { return nil }, time.Second), HandshakeTimeout: 2 * time.Second}

func run(p *Prober, probe tlsconfig.Probe, ap netip.AddrPort) Result {
	return p.Run(context.Background(), probe, Target{Addr: ap.Addr(), Port: ap.Port(), SNI: "probe.test"})
}

func TestHybridServer(t *testing.T) {
	ap := serve(t, tlsconfig.ServerConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { c := testCert(t); return &c, nil }))
	r := run(open, tlsconfig.P1a, ap)
	if r.Outcome != OK || r.CurveID != uint16(tlsconfig.X25519MLKEM768) || r.HRR || r.Version != tls.VersionTLS13 || r.ALPN != "h2" {
		t.Fatalf("P1a: %+v", r)
	}
	if r.Flight.Group != r.CurveID || r.Mismatch != "" || len(r.Chain) != 1 {
		t.Errorf("transcript cross-check: flight %+v mismatch %q chain %d", r.Flight, r.Mismatch, len(r.Chain))
	}
	if len(r.Out) == 0 || len(r.In) == 0 || len(r.In) > TranscriptLimit {
		t.Errorf("transcript sizes in %d out %d", len(r.In), len(r.Out))
	}
	if r := run(open, tlsconfig.P1c, ap); r.Outcome != OK || r.CurveID != uint16(tlsconfig.X25519) {
		t.Errorf("P1c: %s %s", r.Outcome, tlsconfig.GroupName(r.CurveID))
	}
	r = run(open, tlsconfig.P1b, ap)
	if tlsconfig.Supported(tlsconfig.SecP384r1MLKEM1024) {
		if r.Outcome != OK || r.CurveID != uint16(tlsconfig.SecP384r1MLKEM1024) {
			t.Errorf("P1b: %s %s", r.Outcome, tlsconfig.GroupName(r.CurveID))
		}
	} else if r.Outcome == OK {
		t.Errorf("P1b succeeded on a toolchain without SecP384r1MLKEM1024")
	}
}

// TestHelloRetryRequest: a server that only accepts P-256 asks P1a, which sent
// shares for X25519MLKEM768 and X25519, for a second key share.
func TestHelloRetryRequest(t *testing.T) {
	c := testCert(t)
	ap := serve(t, &tls.Config{Certificates: []tls.Certificate{c}, CurvePreferences: []tls.CurveID{tls.CurveP256}})
	r := run(open, tlsconfig.P1a, ap)
	if r.Outcome != OK || !r.HRR || r.CurveID != uint16(tls.CurveP256) || r.Flight.HRRGroup != uint16(tls.CurveP256) {
		t.Fatalf("HRR: %+v", r)
	}
	if r.Mismatch != "" {
		t.Errorf("mismatch %q", r.Mismatch)
	}
}

func TestTLS12Only(t *testing.T) {
	c := testCert(t)
	ap := serve(t, &tls.Config{Certificates: []tls.Certificate{c}, MaxVersion: tls.VersionTLS12})
	r := run(open, tlsconfig.P1a, ap)
	if r.Outcome != OK || r.Version != tls.VersionTLS12 || r.CurveID != uint16(tls.X25519) || r.Flight.Version != tls.VersionTLS12 {
		t.Fatalf("TLS 1.2: %+v", r)
	}
}

func TestFailures(t *testing.T) {
	// A server with no certificate sends an internal_error alert (80).
	alertAP := serve(t, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, errors.New("none") }})
	if r := run(open, tlsconfig.P1a, alertAP); r.Outcome != "tls_alert:80" {
		t.Errorf("alert: %s (%s)", r.Outcome, r.Error)
	}
	// A closed port.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := netip.MustParseAddrPort(ln.Addr().String())
	ln.Close()
	if r := run(open, tlsconfig.P1a, closed); r.Outcome != Refused || !Retryable(r.Outcome) {
		t.Errorf("closed port: %s", r.Outcome)
	}
	// A server that accepts and never answers.
	silent, _ := raw(t, func(c net.Conn) { time.Sleep(3 * time.Second); c.Close() })
	quick := &Prober{Dial: open.Dial, HandshakeTimeout: 300 * time.Millisecond}
	if r := run(quick, tlsconfig.P1a, silent); r.Outcome != HandshakeTimeout {
		t.Errorf("silent server: %s (%s)", r.Outcome, r.Error)
	}
	// A server that reads the hello and hangs up.
	hangup, _ := raw(t, func(c net.Conn) { _, _ = c.Read(make([]byte, 4096)); c.Close() })
	if r := run(open, tlsconfig.P1a, hangup); r.Outcome != Reset {
		t.Errorf("hang-up: %s (%s)", r.Outcome, r.Error)
	}
	// Garbage instead of a ServerHello.
	junk, _ := raw(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		c.Close()
	})
	if r := run(open, tlsconfig.P1a, junk); r.Outcome != ProtocolError {
		t.Errorf("junk: %s (%s)", r.Outcome, r.Error)
	}
}

// TestLargeHelloDropped: a middlebox that drops ClientHellos over 1500 bytes
// fails P1a and passes P1c: the evidence behind finding PQF.
func TestLargeHelloDropped(t *testing.T) {
	c := testCert(t)
	backend := serve(t, &tls.Config{Certificates: []tls.Certificate{c}})
	proxy, _ := raw(t, func(cl net.Conn) {
		defer cl.Close()
		var seen bytes.Buffer
		if _, err := tlsconfig.ReadClientHello(io.TeeReader(cl, &seen)); err != nil || seen.Len() > 1024 { // Go's P1a hello is about 1.5 KB, P1c about 270 bytes
			return
		}
		up, err := net.Dial("tcp", backend.String())
		if err != nil {
			return
		}
		defer up.Close()
		_, _ = up.Write(seen.Bytes())
		go func() { _, _ = io.Copy(up, cl) }()
		_, _ = io.Copy(cl, up)
	})
	if r := run(open, tlsconfig.P1a, proxy); r.Outcome == OK {
		t.Errorf("P1a through the dropping proxy succeeded")
	}
	if r := run(open, tlsconfig.P1c, proxy); r.Outcome != OK {
		t.Errorf("P1c through the proxy: %s (%s)", r.Outcome, r.Error)
	}
}

// TestGuardAtConnect: with the real guard, a dial to loopback is refused at
// connect time, before any packet reaches the listener.
func TestGuardAtConnect(t *testing.T) {
	ap, accepts := raw(t, func(c net.Conn) { c.Close() })
	p := &Prober{Dial: GuardedDial(func(a netip.Addr) error { return guard.Check(a) }, time.Second)}
	r := run(p, tlsconfig.P1a, ap)
	if r.Outcome != GuardRefused || accepts.Load() != 0 {
		t.Fatalf("outcome %s, %d connections accepted", r.Outcome, accepts.Load())
	}
	if !strings.Contains(r.Error, "refused by guard") {
		t.Errorf("error %q", r.Error)
	}
}

func TestTranscriptLimit(t *testing.T) {
	var big []byte
	big = keep(big, make([]byte, 10000))
	big = keep(big, make([]byte, 10000))
	if len(big) != TranscriptLimit {
		t.Fatalf("kept %d", len(big))
	}
}

func FuzzParseServerFlight(f *testing.F) {
	f.Add([]byte{22, 3, 3, 0, 4, 2, 0, 0, 0})
	f.Add([]byte{21, 3, 3, 0, 2, 2, 40})
	f.Add(append([]byte{22, 3, 3, 0, 40, 2, 0, 0, 36, 3, 3}, hrrRandom...))
	f.Fuzz(func(t *testing.T, b []byte) {
		fl, err := ParseServerFlight(b)
		if err == nil && fl.Alert > 255 {
			t.Fatalf("alert %d", fl.Alert)
		}
	})
}

// TestRunRecorded: P1a's recorded handshake verifies offline with the group
// the probe reports, and the hello is the same as an unrecorded run's.
func TestRunRecorded(t *testing.T) {
	ap := serve(t, tlsconfig.ServerConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { c := testCert(t); return &c, nil }))
	r, c := open.RunRecorded(context.Background(), tlsconfig.P1a, Target{Addr: ap.Addr(), Port: ap.Port(), SNI: "probe.test"})
	if r.Outcome != OK || c == nil {
		t.Fatalf("%+v %v", r, c)
	}
	res, err := record.Verify(c.ToServer, c.ToClient, c.KeyLog)
	if err != nil {
		t.Fatal(err)
	}
	if res.Group != r.CurveID || !bytes.Equal(res.Leaf.Raw, r.Chain[0]) {
		t.Fatalf("record proves group %04x, probe reported %04x", res.Group, r.CurveID)
	}
	plain := run(open, tlsconfig.P1a, ap)
	if h1, err1 := tlsconfig.ParseClientHelloMessage(r.Out[5:]); err1 == nil {
		if h2, err2 := tlsconfig.ParseClientHelloMessage(plain.Out[5:]); err2 != nil || fmt.Sprint(h1.SupportedGroups, h1.KeyShares) != fmt.Sprint(h2.SupportedGroups, h2.KeyShares) {
			t.Errorf("recording changed the hello: %v %v", h1, h2)
		}
	}
	// A TLS 1.2 handshake is not kept: the checker verifies TLS 1.3 only.
	c12 := testCert(t)
	ap12 := serve(t, &tls.Config{Certificates: []tls.Certificate{c12}, MaxVersion: tls.VersionTLS12})
	if r, c := open.RunRecorded(context.Background(), tlsconfig.P1a, Target{Addr: ap12.Addr(), Port: ap12.Port(), SNI: "probe.test"}); r.Outcome != OK || c != nil {
		t.Errorf("TLS 1.2: %s, capture %v", r.Outcome, c != nil)
	}
}
