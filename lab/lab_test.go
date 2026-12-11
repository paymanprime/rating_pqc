package lab

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/probe/aia"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

// Start runs the lab's TLS and issuer servers on loopback and returns the
// PKI, the TLS address and a fetcher that reaches the issuer server.
func start(t *testing.T) (*PKI, string, *aia.Fetcher) {
	t.Helper()
	aiaLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(aiaLn.Addr().String())
	p, err := New("lab.test", "http://aia.lab.test:"+port, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: p.AIAHandler(), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(aiaLn) }()
	t.Cleanup(func() { srv.Close() })
	ln, err := tls.Listen("tcp", "127.0.0.1:0", p.TLSConfig())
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
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	f := &aia.Fetcher{
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		CheckName: func(string) error { return nil },
		CheckAddr: func(netip.Addr) error { return nil },
	}
	return p, ln.Addr().String(), f
}

// TestMatrix is T-06 in process: every lab case gets its expected class and
// findings from real handshakes.
func TestMatrix(t *testing.T) {
	p, addr, fetcher := start(t)
	d := &net.Dialer{}
	pr := &tlsprobe.Prober{Dial: func(ctx context.Context, n, _ string) (net.Conn, error) { return d.DialContext(ctx, n, addr) }}
	var anchors []classify.Anchor
	for _, c := range p.Anchors {
		anchors = append(anchors, classify.Anchor{Cert: c, EnforceExpiry: true, EnforceConstraints: true})
	}
	if len(p.Cases) != len(Matrix) || len(Matrix) < 14 {
		t.Fatalf("%d cases", len(p.Cases))
	}
	ctx := context.Background()
	dst := netip.MustParseAddr("45.33.10.10")
	for _, c := range p.Cases {
		in := classify.EndpointInput{Host: c.Host, Now: time.Now(), Anchors: anchors}
		for _, probe := range tlsconfig.Probes {
			r := pr.Run(ctx, probe, tlsprobe.Target{Addr: dst, Port: 443, SNI: c.Host})
			o := classify.Observation{Probe: probe.Name, Region: "lab", Addr: dst, Outcome: r.Outcome, Version: r.Version, CurveID: r.CurveID, HRR: r.HRR}
			for _, der := range r.Chain {
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				o.Chain = append(o.Chain, cert)
			}
			in.Obs = append(in.Obs, o)
		}
		res := classify.ClassifyEndpoint(in, classify.ChromeP256)
		if len(res.FetchURLs) > 0 {
			for _, u := range res.FetchURLs {
				ders, err := fetcher.Fetch(ctx, u)
				if err != nil {
					t.Fatalf("%s: fetch %s: %v", c.ID, u, err)
				}
				for _, der := range ders {
					cert, _ := x509.ParseCertificate(der)
					in.Fetched = append(in.Fetched, cert)
				}
			}
			res = classify.ClassifyEndpoint(in, classify.ChromeP256)
		}
		var codes []string
		for _, f := range res.Findings {
			codes = append(codes, f.Code)
		}
		if err := c.Check(res.Class, codes); err != nil {
			t.Error(err)
		} else {
			t.Logf("%-4s %s  %-30s %v", c.ID, res.Class, c.About, codes)
		}
	}
}

func TestAnchorsPEM(t *testing.T) {
	p, err := New("lab.test", "http://aia.lab.test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseAnchors(p.AnchorsPEM())
	if err != nil || len(got) != 3 {
		t.Fatalf("%d anchors, %v", len(got), err)
	}
	if _, err := New("lab.test", "", classify.ChromeP256.Cutoff); err == nil {
		t.Error("a clock at the cutoff was accepted")
	}
}

func TestSaveLoad(t *testing.T) {
	p, err := New("lab.test", "http://aia.lab.test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/pki.json"
	if err := p.Save(path); err != nil {
		t.Fatal(err)
	}
	q, err := Load(path, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(q.Cases) != len(Matrix) || string(q.Anchors[0].Raw) != string(p.Anchors[0].Raw) || q.Cases[10].Curves[0] != p.Cases[10].Curves[0] ||
		q.Cases[11].MaxVersion != tls.VersionTLS12 || string(q.Cases[0].Chain[0].Raw) != string(p.Cases[0].Chain[0].Raw) {
		t.Fatal("saved PKI differs")
	}
	if _, err := Load(path, classify.ChromeP256.Cutoff.AddDate(1, 0, 0)); err == nil {
		t.Error("an expired lab PKI was loaded")
	}
}
