package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/offline"
	"github.com/paymanprime/rating_pqc/probe/e4tls"
)

type edSigner struct{ k ed25519.PrivateKey }

func (e edSigner) Alg() string                   { return "Ed25519" }
func (e edSigner) KeyID() string                 { return "test" }
func (e edSigner) Sign(m []byte) ([]byte, error) { return ed25519.Sign(e.k, m), nil }

// The bundle verifies the batch, refuses a tampered one or one past its
// window, runs every challenge against a loopback server, and writes a log
// the upload check accepts.
func TestBundle(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "erp.internal.test"}, DNSNames: []string{"erp.internal.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}).Handshake()
				c.Close()
			}()
		}
	}()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	verify := func(alg, _ string, m, s []byte) bool { return alg == "Ed25519" && ed25519.Verify(pub, m, s) }
	is := &offline.Issuer{Store: &e4tls.Memory{}, Signer: edSigner{priv}}
	bj, sig, err := is.Issue("s1", "buyer", "t1", []offline.Target{{Endpoint: "erp.internal.test", Addr: l.Addr().String()}}, 2, 7*24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	bp, sp, out := write("batch.json", bj), write("batch.sig", sig), filepath.Join(dir, "run.jsonl")
	var so, se bytes.Buffer
	if code := run([]string{"run", "-batch", bp, "-sig", sp, "-out", out, "-alg", "Ed25519"}, &so, &se, verify, time.Now); code != 0 {
		t.Fatalf("run: %d %s", code, se.String())
	}
	if !strings.Contains(so.String(), "2 of 2 handshakes completed") {
		t.Errorf("output: %s", so.String())
	}
	log, _ := os.ReadFile(out)
	entries, err := offline.Decode(log)
	if err != nil {
		t.Fatal(err)
	}
	res, err := offline.Accept(bj, sig, entries, "Ed25519", verify, is.Store, time.Now())
	if err != nil || res[0].Succeeded != 2 {
		t.Fatalf("the log was not accepted: %+v %v", res, err)
	}
	// A tampered batch, or one past its window: refused before any connection.
	tp := write("tampered.json", bytes.Replace(bj, []byte("erp.internal.test"), []byte("evil.internal.test"), 1))
	se.Reset()
	if code := run([]string{"verify", "-batch", tp, "-sig", sp, "-alg", "Ed25519"}, &so, &se, verify, time.Now); code != 1 || !strings.Contains(se.String(), "refusing the batch") {
		t.Errorf("a tampered batch: %d %s", code, se.String())
	}
	se.Reset()
	late := func() time.Time { return time.Now().Add(8 * 24 * time.Hour) }
	if code := run([]string{"run", "-batch", bp, "-sig", sp, "-out", out, "-alg", "Ed25519"}, &so, &se, verify, late); code != 1 || !strings.Contains(se.String(), "window closed") {
		t.Errorf("past its window: %d %s", code, se.String())
	}
	// The real keys file without ML-DSA support or keys: refused.
	kp := write("keys.json", []byte(`{"keys":[]}`))
	if code := run([]string{"verify", "-batch", bp, "-sig", sp, "-keys", kp}, &so, &se, nil, time.Now); code != 1 {
		t.Errorf("an empty keys file: %d", code)
	}
}
