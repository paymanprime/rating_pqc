package prober

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/mtc"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/probe/record"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

func monitorGroup(m probemsg.MonTarget) probemsg.Group {
	return probemsg.Group{V: probemsg.Version3, Kind: probemsg.KindMonitor, CheckID: probemsg.MonitorID, GroupID: 70, Attempt: 1,
		Region: "eu-west-2", Deadline: time.Now().Add(time.Minute), Mon: &m}
}

func monitorResult(t *testing.T, p *Prober, st *memStore, g probemsg.Group) probemsg.Result {
	t.Helper()
	if err := p.Handle(context.Background(), mustJSON(g)); err != nil {
		t.Fatal(err)
	}
	b := st.get(probemsg.ResultKeyFor(g, p.Region))
	if b == nil {
		t.Fatal("no result object")
	}
	var r probemsg.Result
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Monitor) != len(g.Mon.Jobs) {
		t.Fatalf("%d observations for %d jobs", len(r.Monitor), len(g.Mon.Jobs))
	}
	return r
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

// smtpServer speaks just enough SMTP to reach STARTTLS, then TLS 1.3. With
// inject it sends a line after its 220, which the probe must refuse.
func smtpServer(t *testing.T, starttls, inject bool, cert tls.Certificate) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				fmt.Fprint(c, "220 mx.probe.test ESMTP test\r\n")
				for {
					l, err := br.ReadString('\n')
					if err != nil {
						return
					}
					switch strings.ToUpper(strings.Fields(l + " x")[0]) {
					case "EHLO":
						if starttls {
							fmt.Fprint(c, "250-mx.probe.test\r\n250-SIZE 1000\r\n250 STARTTLS\r\n")
						} else {
							fmt.Fprint(c, "250-mx.probe.test\r\n250 SIZE 1000\r\n")
						}
					case "STARTTLS":
						if inject {
							fmt.Fprint(c, "220 go ahead\r\n250 injected\r\n")
							return
						}
						fmt.Fprint(c, "220 go ahead\r\n")
						s := tls.Server(c, tlsconfig.ServerConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }))
						_ = s.Handshake()
						return
					case "QUIT":
						fmt.Fprint(c, "221 bye\r\n")
						return
					case "MAIL":
						t.Error("the probe sent MAIL FROM")
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

// startSSHD runs the system's OpenSSH server, or skips.
func startSSHD(t *testing.T) string {
	bin, err := exec.LookPath("sshd")
	if err != nil {
		if bin, err = exec.LookPath("/usr/sbin/sshd"); err != nil {
			t.Skip("sshd not installed")
		}
	}
	_ = os.MkdirAll("/run/sshd", 0o755)
	dir := t.TempDir()
	key := filepath.Join(dir, "host_ed25519")
	if out, err := exec.Command("ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg := filepath.Join(dir, "sshd_config")
	_ = os.WriteFile(cfg, []byte(fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nPidFile %s/pid\nUsePAM no\nStrictModes no\n", port, key, dir)), 0o600)
	cmd := exec.Command(bin, "-D", "-e", "-f", cfg)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return addr
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("sshd did not start")
	return ""
}

// route sends a connection for a monitored port to the local server behind it.
func route(m map[int]string) tlsprobe.DialFunc {
	d := &net.Dialer{Timeout: 2 * time.Second}
	return func(ctx context.Context, n, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var n2 int
		fmt.Sscan(port, &n2)
		to, ok := m[n2]
		if !ok {
			return nil, fmt.Errorf("no test server for port %s", port)
		}
		return d.DialContext(ctx, n, to)
	}
}

func TestMonitorTLS(t *testing.T) {
	p, st, _ := newProber(t)
	r := monitorResult(t, p, st, monitorGroup(probemsg.MonTarget{TargetID: 9, Protocol: probemsg.ProtoTLS, Host: "a.probe.test", Port: 8443,
		Addr: "198.51.100.30", Jobs: []probemsg.MonJob{{ID: 1, Probe: "P1a"}, {ID: 2, Probe: codecprobe.JobP4}, {ID: 3, Probe: codecprobe.JobP2, Arg: "X25519MLKEM768"}, {ID: 4, Probe: "P6"}}}))
	p1a := r.Monitor[0]
	if p1a.Outcome != tlsprobe.OK || p1a.TLS == nil || p1a.TLS.CurveID != uint16(tls.X25519MLKEM768) || len(p1a.TLS.Chain) != 1 || r.Certs[p1a.TLS.Chain[0]] == nil {
		t.Fatalf("P1a: %+v", p1a)
	}
	if p4 := r.Monitor[1]; len(p4.Codec) != 4 {
		t.Errorf("P4 sent %d hellos, want H1 to H4", len(p4.Codec))
	}
	if p2 := r.Monitor[2]; len(p2.P2) != 1 || p2.P2[0].Support != codecprobe.Supported || len(p2.Codec) == 0 || len(p2.Codec) > 2 {
		t.Errorf("P2 for one group: %+v", p2.P2)
	}
	if p6 := r.Monitor[3]; len(p6.Codec) != 4 { // L-C and H1 (drop), the draft hybrid, TLS 1.2
		t.Errorf("P6 sent %d hellos", len(p6.Codec))
	}
	if r.Monitor[0].TargetID != 9 || r.Monitor[3].JobID != 4 {
		t.Error("observations do not name their jobs")
	}
}

// A dispute's re-measurement asks P1a to keep its record: it is stored
// under records/r1/ and named in the observation; an ordinary P1a keeps none.
func TestMonitorRecordsForDisputes(t *testing.T) {
	p, st, _ := newProber(t)
	r := monitorResult(t, p, st, monitorGroup(probemsg.MonTarget{TargetID: 9, Protocol: probemsg.ProtoTLS, Host: "a.probe.test", Port: 8443,
		Addr: "198.51.100.30", Jobs: []probemsg.MonJob{{ID: 1, Probe: "P1a", Arg: probemsg.ArgRecord}, {ID: 2, Probe: "P1b"}}}))
	d := r.Monitor[0].TLS.RecordDigest
	if d == "" || r.Monitor[1].TLS.RecordDigest != "" {
		t.Fatalf("record digests %q %q", d, r.Monitor[1].TLS.RecordDigest)
	}
	b := st.get(record.Key(record.KindR1, d))
	rec, err := record.Decode(b, d)
	if err != nil || rec.Target.Host != "a.probe.test" || rec.Claim.Group != uint16(tls.X25519MLKEM768) {
		t.Fatalf("%v %+v", err, rec)
	}
	bad := monitorGroup(probemsg.MonTarget{TargetID: 9, Protocol: probemsg.ProtoTLS, Host: "a.probe.test", Port: 8443, Addr: "198.51.100.30",
		Jobs: []probemsg.MonJob{{ID: 1, Probe: "P1b", Arg: probemsg.ArgRecord}}})
	if err := bad.Validate(); err == nil {
		t.Error("a record asked of P1b was accepted")
	}
}

func TestMonitorOptedOut(t *testing.T) {
	p, st, g := newProber(t)
	g.names["a.probe.test"] = true
	r := monitorResult(t, p, st, monitorGroup(probemsg.MonTarget{TargetID: 9, Protocol: probemsg.ProtoTLS, Host: "a.probe.test", Port: 443,
		Addr: "198.51.100.30", Jobs: []probemsg.MonJob{{ID: 1, Probe: "P1a"}, {ID: 2, Probe: codecprobe.JobP4}}}))
	for _, o := range r.Monitor {
		if o.Outcome != tlsprobe.Denylisted || o.TLS != nil || len(o.Codec) > 0 {
			t.Errorf("opted-out target probed: %+v", o)
		}
	}
	g.names = map[string]bool{}
	g.prefix = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	r = monitorResult(t, p, st, monitorGroup(probemsg.MonTarget{TargetID: 9, Protocol: probemsg.ProtoSSH, Host: "a.probe.test", Port: 22,
		Addr: "198.51.100.30", Jobs: []probemsg.MonJob{{ID: 1, Probe: probemsg.ProbeSSH}}}))
	if r.Monitor[0].Outcome != tlsprobe.Denylisted || r.Monitor[0].SSH != nil {
		t.Errorf("opted-out address probed: %+v", r.Monitor[0])
	}
}

func TestMonitorMail(t *testing.T) {
	p, st, _ := newProber(t)
	cert := selfSigned(t, "mx.probe.test")
	mx := func(starttls, inject bool) probemsg.MonObs {
		p.Monitor.Dial = route(map[int]string{25: smtpServer(t, starttls, inject, cert)})
		return monitorResult(t, p, st, monitorGroup(probemsg.MonTarget{TargetID: 5, Protocol: probemsg.ProtoSMTP, Host: "mx.probe.test", Port: 25,
			Addr: "198.51.100.31", Jobs: []probemsg.MonJob{{ID: 1, Probe: probemsg.ProbeMX}}})).Monitor[0]
	}
	o := mx(true, false)
	if o.Outcome != tlsprobe.OK || o.Mail == nil || !o.Mail.StartTLS || !strings.Contains(o.Mail.Greeting, "mx.probe.test") ||
		o.TLS == nil || o.TLS.Version != tls.VersionTLS13 || o.TLS.CurveID != uint16(tls.X25519MLKEM768) {
		t.Fatalf("mail: %+v %+v", o, o.TLS)
	}
	if o := mx(false, false); o.Outcome != probemsg.OutcomeNoStartTLS || o.TLS != nil {
		t.Errorf("no STARTTLS: %+v", o)
	}
	if o := mx(true, true); o.Outcome != probemsg.OutcomeInjection || o.TLS != nil {
		t.Errorf("injection: %+v", o)
	}
}

func TestMonitorSSH(t *testing.T) {
	p, st, _ := newProber(t)
	p.Monitor.Dial = route(map[int]string{2222: startSSHD(t)})
	o := monitorResult(t, p, st, monitorGroup(probemsg.MonTarget{TargetID: 6, Protocol: probemsg.ProtoSSH, Host: "sftp.probe.test", Port: 2222,
		Addr: "198.51.100.32", Jobs: []probemsg.MonJob{{ID: 1, Probe: probemsg.ProbeSSH}}})).Monitor[0]
	if o.Outcome != probemsg.OutcomeOK || o.SSH == nil || len(o.SSH.Offer.Kex) == 0 || o.SSH.Key == nil || o.SSH.Key.Type != "ssh-ed25519" {
		t.Fatalf("SSH: %+v %+v", o, o.SSH)
	}
}

func TestMonitorIdentityProvider(t *testing.T) {
	p, st, g := newProber(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			fmt.Fprint(w, `{"issuer":"https://login.probe.test","jwks_uri":"https://keys.probe.test/keys","id_token_signing_alg_values_supported":["ES256"]}`)
		case "/keys":
			fmt.Fprint(w, `{"keys":[{"kty":"EC","crv":"P-384","kid":"k1","use":"sig"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	leaf, roots := caSigned(t, "login.probe.test", "keys.probe.test")
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	p.Monitor.Dial, p.Monitor.RootCAs = route(map[int]string{443: srv.Listener.Addr().String()}), roots
	job := func() probemsg.MonObs {
		return monitorResult(t, p, st, monitorGroup(probemsg.MonTarget{TargetID: 7, Protocol: probemsg.ProtoOIDC, Host: "login.probe.test", Port: 443,
			Domains: []string{"probe.test"}, Jobs: []probemsg.MonJob{{ID: 1, Probe: probemsg.ProbeOIDC}}})).Monitor[0]
	}
	o := job()
	if o.Outcome != probemsg.OutcomeOK || o.OIDC == nil || len(o.OIDC.Keys) != 1 || o.OIDC.Keys[0].Param != "P-384" {
		t.Fatalf("OIDC: %+v %+v", o, o.OIDC)
	}
	// A key-set host that has opted out is not fetched, though the issuer may be.
	g.names["keys.probe.test"] = true
	if o := job(); o.Outcome == probemsg.OutcomeOK || o.OIDC != nil && len(o.OIDC.Keys) > 0 || !strings.Contains(o.Error, "opted out") {
		t.Fatalf("opted-out key set fetched: %+v", o)
	}
}

func TestMonitorDNSKEYWithoutResolver(t *testing.T) {
	p, st, _ := newProber(t)
	o := monitorResult(t, p, st, monitorGroup(probemsg.MonTarget{TargetID: 8, Protocol: probemsg.ProtoDNSSEC, Host: "probe.test",
		Jobs: []probemsg.MonJob{{ID: 1, Probe: probemsg.ProbeDNSKEY}}})).Monitor[0]
	if o.Outcome != probemsg.OutcomeUnreachable || !strings.Contains(o.Error, "resolver") {
		t.Fatalf("%+v", o)
	}
}

// caSigned makes a test CA and a leaf it signs for the names.
func caSigned(t *testing.T, names ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

// Stage 5: SAML metadata on the supplier's domain is read; off it, refused.
func TestMonitorSAML(t *testing.T) {
	p, st, _ := newProber(t)
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "saml signing"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	md := fmt.Sprintf(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.probe.test">
<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor></md:IDPSSODescriptor></md:EntityDescriptor>`,
		base64.StdEncoding.EncodeToString(der))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/saml/metadata" && r.URL.RawQuery == "app=pqr" {
			fmt.Fprint(w, md)
			return
		}
		http.NotFound(w, r)
	}))
	leaf, roots := caSigned(t, "idp.probe.test")
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	p.Monitor.Dial, p.Monitor.RootCAs = route(map[int]string{443: srv.Listener.Addr().String()}), roots
	job := func(domains []string) probemsg.MonObs {
		return monitorResult(t, p, st, monitorGroup(probemsg.MonTarget{TargetID: 11, Protocol: probemsg.ProtoSAML, Host: "idp.probe.test", Port: 443,
			Path: "/saml/metadata?app=pqr", Domains: domains, Jobs: []probemsg.MonJob{{ID: 1, Probe: probemsg.ProbeSAML}}})).Monitor[0]
	}
	o := job([]string{"probe.test"})
	if o.Outcome != probemsg.OutcomeOK || o.SAML == nil || len(o.SAML.Keys) != 1 || o.SAML.Keys[0].Key.Param != "P-384" {
		t.Fatalf("SAML: %+v %+v", o, o.SAML)
	}
	if o := job([]string{"supplier.example"}); o.Outcome == probemsg.OutcomeOK || !strings.Contains(o.Error, "not on the supplier's domains") {
		t.Fatalf("metadata off the supplier's domains read: %+v", o)
	}
}

// Stage 5: a sign-in host with no discovery document leads, through its
// sign-in page, to the identity provider; the candidates are reported.
func TestMonitorFindsIdentityProvider(t *testing.T) {
	p, st, _ := newProber(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "https://login.probe.test/oauth2/default/v1/authorize?client_id=app&response_type=code", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	leaf, roots := caSigned(t, "app.probe.test", "login.probe.test")
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	p.Monitor.Dial, p.Monitor.RootCAs = route(map[int]string{443: srv.Listener.Addr().String()}), roots
	o := monitorResult(t, p, st, monitorGroup(probemsg.MonTarget{TargetID: 12, Protocol: probemsg.ProtoOIDC, Host: "app.probe.test", Port: 443,
		Domains: []string{"probe.test"}, Jobs: []probemsg.MonJob{{ID: 1, Probe: probemsg.ProbeOIDC}}})).Monitor[0]
	if o.Outcome != probemsg.OutcomeNoDiscovery || o.IDP == nil || len(o.IDP.Candidates) != 1 ||
		o.IDP.Candidates[0].URL != "https://login.probe.test/oauth2/default" {
		t.Fatalf("%+v %+v", o, o.IDP)
	}
}

// Stage 5: MTC detection runs only where it is configured; against a server
// that knows nothing of trust_anchors it completes and finds nothing.
func TestMonitorMTC(t *testing.T) {
	p, st, _ := newProber(t)
	group := monitorGroup(probemsg.MonTarget{TargetID: 13, Protocol: probemsg.ProtoTLS, Host: "a.probe.test", Port: 8443,
		Addr: "198.51.100.30", Jobs: []probemsg.MonJob{{ID: 1, Probe: probemsg.ProbeMTC}}})
	if o := monitorResult(t, p, st, group).Monitor[0]; o.Outcome != probemsg.OutcomeNotSet || o.MTC != nil {
		t.Fatalf("unconfigured: %+v", o)
	}
	leaf, _ := caSigned(t, "a.probe.test")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS13})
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
			go func() { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }()
		}
	}()
	p.Monitor.Dial = route(map[int]string{8443: ln.Addr().String()})
	p.Monitor.MTC = mtc.Config{ExtType: 0xFFCE, MTCCAs: []string{"32473.100"}}
	o := monitorResult(t, p, st, group).Monitor[0]
	if o.Outcome != probemsg.OutcomeOK || o.MTC == nil || !o.MTC.Asked || o.MTC.Found() || len(o.MTC.Available) != 0 {
		t.Fatalf("configured: %+v %+v", o, o.MTC)
	}
}
