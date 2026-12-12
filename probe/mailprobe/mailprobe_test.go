package mailprobe

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func cert(t *testing.T) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mx.lab.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"mx.lab.test"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// smtpServer is a minimal STARTTLS server in front of crypto/tls.
func smtpServer(t *testing.T, cfg *tls.Config, afterStartTLS string, offer bool) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		fmt.Fprint(c, "220-mx.lab.test ESMTP\r\n220 test server\r\n")
		br.ReadString('\n')
		ext := "250-mx.lab.test\r\n250-PIPELINING\r\n"
		if offer {
			ext += "250-STARTTLS\r\n"
		}
		fmt.Fprint(c, ext+"250 8BITMIME\r\n")
		if !offer {
			return
		}
		br.ReadString('\n')
		fmt.Fprint(c, "220 2.0.0 Ready to start TLS\r\n"+afterStartTLS)
		tls.Server(c, cfg).Handshake()
	}()
	return l.Addr().String()
}

func p1a(t *testing.T, s *Session) (*Sniff, tls.ConnectionState) {
	sn := &Sniff{Conn: s.Conn}
	tc := tls.Client(sn, &tls.Config{ServerName: "mx.lab.test", InsecureSkipVerify: true}) // chain is checked separately
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	return sn, tc.ConnectionState()
}

func TestGoServers(t *testing.T) {
	c := cert(t)
	// Go's own server: hybrid with the client's first share.
	s, err := StartTLS(smtpServer(t, &tls.Config{Certificates: []tls.Certificate{c}}, "", true), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sn, st := p1a(t, s)
	if sn.Retried || sn.Group != 0x11EC || st.Version != tls.VersionTLS13 {
		t.Errorf("default server: retried=%v group=%#x", sn.Retried, sn.Group)
	}
	// A server limited to P-384 must ask for it: a retry, recorded.
	s, err = StartTLS(smtpServer(t, &tls.Config{Certificates: []tls.Certificate{c}, CurvePreferences: []tls.CurveID{tls.CurveP384}}, "", true), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if sn, _ = p1a(t, s); !sn.Retried || sn.Group != 24 {
		t.Errorf("P-384 server: retried=%v group=%#x, want retry for 0x18", sn.Retried, sn.Group)
	}
	// No STARTTLS offered.
	if _, err = StartTLS(smtpServer(t, nil, "", false), 5*time.Second); err != ErrNoStartTLS {
		t.Errorf("no STARTTLS: %v", err)
	}
	// Plaintext injected after the 220 is refused.
	if _, err = StartTLS(smtpServer(t, &tls.Config{Certificates: []tls.Certificate{c}}, "250 injected\r\n", true), 5*time.Second); err == nil ||
		!strings.Contains(err.Error(), "after 220") {
		t.Errorf("injection: %v", err)
	}
}

// TestPostfix runs against a local Postfix with STARTTLS on port 2525, if present.
func TestPostfix(t *testing.T) {
	c, err := net.DialTimeout("tcp", "127.0.0.1:2525", time.Second)
	if err != nil {
		t.Skip("no local Postfix on 127.0.0.1:2525")
	}
	c.Close()
	s, err := StartTLS("127.0.0.1:2525", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sn, st := p1a(t, s)
	t.Logf("Postfix: greeting %q; EHLO %v; TLS %#x suite %#x group %#x retried %v", s.Greeting, s.EHLO, st.Version, st.CipherSuite, sn.Group, sn.Retried)
	if st.Version != tls.VersionTLS13 || sn.Group == 0 {
		t.Errorf("unexpected Postfix result")
	}
}
