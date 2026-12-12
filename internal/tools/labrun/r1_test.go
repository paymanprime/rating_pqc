package labrun

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
)

func cert(t *testing.T, name string) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tm := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tm, tm, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func target(t *testing.T, addr string, sni string) (Target, netip.Addr) {
	ap := netip.MustParseAddrPort(addr)
	return Target{Host: ap.Addr().String(), Port: int(ap.Port()), SNI: sni}, ap.Addr()
}

func TestR1SSH(t *testing.T) {
	bin, err := exec.LookPath("sshd")
	if err != nil {
		if bin, err = exec.LookPath("/usr/sbin/sshd"); err != nil {
			t.Skip("sshd not installed")
		}
	}
	_ = os.MkdirAll("/run/sshd", 0o755)
	dir := t.TempDir()
	key := filepath.Join(dir, "hk")
	if out, err := exec.Command("ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg := filepath.Join(dir, "cfg")
	_ = os.WriteFile(cfg, []byte(fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nPidFile %s/pid\nUsePAM no\nStrictModes no\nKexAlgorithms curve25519-sha256\n", port, key, dir)), 0o600)
	cmd := exec.Command(bin, "-D", "-e", "-f", cfg)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	tg, a := target(t, addr, "lab33.lab.test")
	got, err := (&Env{}).observeR1(context.Background(), []string{ProbeSSH}, tg, a, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got["ssh.kex"] != "curve25519-sha256" || got["ssh.hostkey.pq"] != "false" || got["ssh.hostkey"] != "ssh-ed25519" {
		t.Fatalf("%v", got)
	}
	if ms := Compare(Target{Expect: map[string]string{"ssh.kex": "curve25519-sha256"}}, got); len(ms) != 0 {
		t.Errorf("%v", ms)
	}
}

func TestR1MailAndIdentityProvider(t *testing.T) {
	c := cert(t, "lab36.lab.test")
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				fmt.Fprint(conn, "220 lab36 ESMTP\r\n")
				for {
					l, err := br.ReadString('\n')
					if err != nil {
						return
					}
					switch {
					case strings.HasPrefix(l, "EHLO"):
						fmt.Fprint(conn, "250-lab36\r\n250 STARTTLS\r\n")
					case strings.HasPrefix(l, "STARTTLS"):
						fmt.Fprint(conn, "220 go\r\n")
						s := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{c}, CurvePreferences: []tls.CurveID{tls.CurveP384}})
						_ = s.Handshake()
						return
					}
				}
			}(conn)
		}
	}()
	tg, a := target(t, ln.Addr().String(), "lab36.lab.test")
	got, err := (&Env{}).observeR1(context.Background(), []string{ProbeSMTP}, tg, a, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// The server wants P-384, which the probe does not share first: a retry.
	if got["smtp.group"] != "P-384" || got["smtp.hrr"] != "true" || got["smtp.starttls"] != "true" {
		t.Fatalf("mail: %v", got)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			fmt.Fprint(w, `{"issuer":"https://lab.test","jwks_uri":"https://lab.test/jwks.json"}`)
		case "/jwks.json":
			fmt.Fprint(w, `{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig"},{"kty":"RSA","alg":"RS256","n":"AQAB","use":"sig"},{"kty":"RSA","use":"enc","n":"AQAB"}]}`)
		}
	}))
	srv.StartTLS()
	t.Cleanup(srv.Close)
	tg, a = target(t, srv.Listener.Addr().String(), "lab40.lab.test")
	got, err = (&Env{}).observeR1(context.Background(), []string{ProbeOIDC}, tg, a, 5*time.Second)
	if err != nil || got["oidc.algs"] != "ES256,RS256" {
		t.Fatalf("identity provider: %v %v", got, err)
	}
}

func TestSSHChoice(t *testing.T) {
	for offer, want := range map[string]string{
		"sntrup761x25519-sha512@openssh.com,curve25519-sha256,mlkem768x25519-sha256": "mlkem768x25519-sha256",
		"sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com":                  "sntrup761x25519-sha512",
		"diffie-hellman-group1-sha1":                                                 "",
	} {
		if got := SSHChoice(strings.Split(offer, ",")); got != want {
			t.Errorf("%s: %q, want %q", offer, got, want)
		}
	}
	if !pqHostKey("ssh-mldsa65@openssh.com") || pqHostKey("ssh-ed25519") {
		t.Error("post-quantum host keys")
	}
}
