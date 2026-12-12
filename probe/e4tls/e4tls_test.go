package e4tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/hello"
)

func cert(t *testing.T, rsaKey bool, names ...string) tls.Certificate {
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	var pub, priv any
	if rsaKey {
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		pub, priv = &k.PublicKey, k
	} else {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		pub, priv = &k.PublicKey, k
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// server is a supplier endpoint we cannot reach, run here by crypto/tls.
func server(t *testing.T, cfg *tls.Config) string {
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
			go func() { tls.Server(c, cfg).Handshake(); c.Close() }()
		}
	}()
	return l.Addr().String()
}

func issue(st *Memory, name string, ttl time.Duration) [32]byte {
	var v [32]byte
	rand.Read(v[:])
	st.Issue(Challenge{Value: v, Supplier: "s1", Endpoint: name, Expires: time.Now().Add(ttl)})
	return v
}

func TestProveAndCheck(t *testing.T) {
	cases := []struct {
		name    string
		cfg     *tls.Config
		group   hello.Group
		retried bool
	}{
		{"hybrid, ECDSA leaf", &tls.Config{Certificates: []tls.Certificate{cert(t, false, "sftp.lab.test")}}, hello.X25519MLKEM768, false},
		{"X25519 only, RSA leaf", &tls.Config{Certificates: []tls.Certificate{cert(t, true, "sftp.lab.test")}, CurvePreferences: []tls.CurveID{tls.X25519}}, hello.X25519, false},
		{"P-384 by retry", &tls.Config{Certificates: []tls.Certificate{cert(t, false, "sftp.lab.test")}, CurvePreferences: []tls.CurveID{tls.CurveP384}}, hello.P384, true},
		{"P-256 by retry", &tls.Config{Certificates: []tls.Certificate{cert(t, false, "sftp.lab.test")}, CurvePreferences: []tls.CurveID{tls.CurveP256}}, hello.P256, true},
	}
	for _, c := range cases {
		st := &Memory{}
		v := issue(st, "sftp.lab.test", 24*time.Hour)
		rec, err := Prove(server(t, c.cfg), "sftp.lab.test", v, 5*time.Second)
		if err != nil {
			t.Fatalf("%s: prove: %v", c.name, err)
		}
		ev, err := Check(rec, st, time.Now())
		if err != nil {
			t.Fatalf("%s: check: %v", c.name, err)
		}
		if ev.Group != c.group || ev.Retried != c.retried {
			t.Errorf("%s: group %v retried %v, want %v %v", c.name, ev.Group, ev.Retried, c.group, c.retried)
		}
		t.Logf("%-24s E4: %v suite %#04x retried=%v chain=%v; %d bytes up, %d down", c.name, ev.Group, ev.Suite, ev.Retried, ev.Chain, len(rec.ToServer), len(rec.ToClient))
		// Replay: the same record a second time.
		if _, err := Check(rec, st, time.Now()); err != ErrChallenge {
			t.Errorf("%s: replay accepted: %v", c.name, err)
		}
	}
}

func TestCheckRefuses(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{cert(t, false, "sftp.lab.test")}}
	addr := server(t, cfg)
	fresh := func(name string, ttl time.Duration) (*Record, *Memory) {
		st := &Memory{}
		v := issue(st, name, ttl)
		rec, err := Prove(addr, name, v, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return rec, st
	}
	// A challenge we never issued.
	rec, _ := fresh("sftp.lab.test", time.Hour)
	if _, err := Check(rec, &Memory{}, time.Now()); err != ErrChallenge {
		t.Errorf("unknown challenge: %v", err)
	}
	// Expired.
	rec, st := fresh("sftp.lab.test", time.Hour)
	if _, err := Check(rec, st, time.Now().Add(2*time.Hour)); err != ErrChallenge {
		t.Errorf("expired challenge: %v", err)
	}
	// Issued for another endpoint: the certificate does not cover it.
	rec, st = fresh("api.lab.test", time.Hour)
	if _, err := Check(rec, st, time.Now()); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("wrong name: %v", err)
	}
	// The group in the ServerHello changed after the fact.
	rec, st = fresh("sftp.lab.test", time.Hour)
	b := append([]byte{}, rec.ToClient...)
	i := strings.Index(string(b), "\x00\x33\x04\x64\x11\xec") // key_share ext, length 1124, group 0x11EC
	if i < 0 {
		t.Fatal("key share not found")
	}
	b[i+4], b[i+5] = 0x11, 0xeb
	rec.ToClient = b
	if _, err := Check(rec, st, time.Now()); err == nil {
		t.Error("altered group accepted")
	} else {
		t.Logf("altered group refused: %v", err)
	}
	// The server's random changed: lengths still fine, so only the signature can catch it.
	rec, st = fresh("sftp.lab.test", time.Hour)
	b = append([]byte{}, rec.ToClient...)
	b[5+4+2+5] ^= 1 // inside the ServerHello random
	rec.ToClient = b
	if _, err := Check(rec, st, time.Now()); err == nil || !strings.Contains(err.Error(), "CertificateVerify") {
		t.Errorf("altered server random: %v", err)
	} else {
		t.Logf("altered server random refused: %v", err)
	}
	// A different challenge pasted into the stored record.
	rec, st = fresh("sftp.lab.test", time.Hour)
	rec.ToServer = append([]byte{}, rec.ToServer...)
	rec.ToServer[11] ^= 1
	if _, err := Check(rec, st, time.Now()); err != ErrChallenge {
		t.Errorf("edited random: %v", err)
	}
}

// FuzzCheck: an upload can come from anyone; malformed bytes must be refused, never crash the checker.
func FuzzCheck(f *testing.F) {
	f.Add([]byte{22, 3, 1, 0, 4, 1, 0, 0, 0}, []byte{22, 3, 3, 0, 0})
	f.Fuzz(func(t *testing.T, up, down []byte) {
		Check(&Record{Name: "x", ToServer: up, ToClient: down, KeyLog: nil}, &Memory{}, time.Now())
	})
}
