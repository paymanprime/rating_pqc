package record

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func certWith(t testing.TB, k crypto.Signer) tls.Certificate {
	tm := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "lab.test"},
		DNSNames: []string{"lab.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tm, tm, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func cert(t testing.TB) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return certWith(t, k)
}

// capture runs a real handshake through a Tee to addr, or to an in-process
// Go server with srv, and returns the bytes and key log.
func capture(t testing.TB, srv *tls.Config, addr string) (toServer, toClient []byte, kl *KeyLog, st tls.ConnectionState) {
	t.Helper()
	if srv != nil {
		// Loopback TCP, not net.Pipe: after a HelloRetryRequest both sides
		// write at once (change_cipher_spec records), which deadlocks a pipe.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Skip(err)
		}
		defer ln.Close()
		go func() {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			sc := tls.Server(s, srv)
			if sc.Handshake() == nil {
				buf := make([]byte, 1)
				_, _ = sc.Read(buf) // wait for the client to hang up
			}
			s.Close()
		}()
		addr = ln.Addr().String()
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	tee := &Tee{Conn: c}
	kl = &KeyLog{}
	cl := tls.Client(tee, &tls.Config{ServerName: "lab.test", InsecureSkipVerify: true, KeyLogWriter: kl, MinVersion: tls.VersionTLS13})
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := cl.Handshake(); err != nil {
		t.Fatal(err)
	}
	st = cl.ConnectionState()
	c.Close()
	toServer, toClient = tee.Bytes()
	return toServer, toClient, kl, st
}

// U-08.
func TestVerifyRecordedHandshake(t *testing.T) {
	ec := cert(t)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	for _, k := range []struct {
		name    string
		cfg     *tls.Config
		retried bool
		group   uint16
		scheme  uint16
	}{
		{"hybrid, no retry", &tls.Config{Certificates: []tls.Certificate{ec}}, false, 0x11EC, 0x0403},
		{"P-384 after a retry", &tls.Config{Certificates: []tls.Certificate{ec}, CurvePreferences: []tls.CurveID{tls.CurveP384}}, true, 0x0018, 0x0403},
		{"RSA-PSS", &tls.Config{Certificates: []tls.Certificate{certWith(t, rk)}}, false, 0x11EC, 0x0804},
		{"ECDSA P-521", &tls.Config{Certificates: []tls.Certificate{certWith(t, p521)}}, false, 0x11EC, 0x0603},
	} {
		ts, tc, kl, st := capture(t, k.cfg, "")
		res, err := Verify(ts, tc, kl.String())
		if err != nil {
			t.Fatalf("%s: %v", k.name, err)
		}
		if res.Group != k.group || res.Retried != k.retried || res.SigScheme != k.scheme || !bytes.Equal(res.Leaf.Raw, k.cfg.Certificates[0].Certificate[0]) || res.Suite != st.CipherSuite {
			t.Fatalf("%s: got group %04x retried %v scheme %04x suite %04x", k.name, res.Group, res.Retried, res.SigScheme, res.Suite)
		}
		t.Logf("ok  %-20s group 0x%04X suite 0x%04X retried %-5v scheme 0x%04X; %d bytes to server, %d to client",
			k.name, res.Group, res.Suite, res.Retried, res.SigScheme, len(ts), len(tc))
	}
}

// TestChaChaRecord: a TLS_CHACHA20_POLY1305_SHA256 handshake against
// OpenSSL's s_server, which can be told to choose it.
func TestChaChaRecord(t *testing.T) {
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("no openssl")
	}
	dir := t.TempDir()
	key, crt := filepath.Join(dir, "k.pem"), filepath.Join(dir, "c.pem")
	if out, err := exec.Command(bin, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
		"-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=lab.test").CombinedOutput(); err != nil {
		t.Skipf("openssl req: %v %s", err, out)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	addr := "127.0.0.1:" + itoa(port)
	srv := exec.Command(bin, "s_server", "-accept", addr, "-cert", crt, "-key", key, "-tls1_3",
		"-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256", "-quiet")
	if err := srv.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { _ = srv.Process.Kill(); _ = srv.Wait() }()
	for i := 0; i < 50; i++ { // s_server serves connections one after another, so probing it is harmless
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	ts, tc, kl, st := capture(t, nil, addr)
	if st.CipherSuite != tls.TLS_CHACHA20_POLY1305_SHA256 {
		t.Fatalf("suite %04x", st.CipherSuite)
	}
	res, err := Verify(ts, tc, kl.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("ok  ChaCha20-Poly1305 record: group 0x%04X scheme 0x%04X", res.Group, res.SigScheme)
	tc[len(tc)-20] ^= 1
	if _, err := Verify(ts, tc, kl.String()); err == nil {
		t.Fatal("tampered ChaCha20 ciphertext accepted")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestChaCha20Poly1305RFC8439(t *testing.T) {
	// RFC 8439, 2.8.2; the ciphertext was produced independently by Python's
	// cryptography package, and the tag is the RFC's.
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0x80 + i)
	}
	nonce, _ := hex.DecodeString("070000004041424344454647")
	ad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	ct, _ := hex.DecodeString("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116" +
		"1ae10b594f09e26a7e902ecbd0600691")
	got, err := chachaPoly{key}.Open(nil, nonce, ct, ad)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("Open: %v %q", err, got)
	}
	ct[0] ^= 1
	if _, err := (chachaPoly{key}).Open(nil, nonce, ct, ad); err == nil {
		t.Fatal("tampered message accepted")
	}
	// RFC 8439, 2.5.2: the Poly1305 example.
	pk, _ := hex.DecodeString("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
	tag := poly1305(pk, []byte("Cryptographic Forum Research Group"))
	if hex.EncodeToString(tag[:]) != "a8061dc1305136c6c22b8baf0c0127a9" {
		t.Fatalf("Poly1305 tag %x", tag)
	}
}

func TestKeyLogKeepsOnlyHandshakeSecrets(t *testing.T) {
	_, _, kl, _ := capture(t, &tls.Config{Certificates: []tls.Certificate{cert(t)}}, "")
	lines := strings.Split(strings.TrimSpace(kl.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d key-log lines", len(lines))
	}
	for _, line := range lines {
		if !strings.Contains(line, "HANDSHAKE_TRAFFIC_SECRET") {
			t.Fatalf("stored a non-handshake secret: %q", strings.Fields(line)[0])
		}
	}
	if bad := UnexpectedKeyLogLines("CLIENT_TRAFFIC_SECRET_0 aa bb\n" + kl.String()); len(bad) != 1 || bad[0] != "CLIENT_TRAFFIC_SECRET_0" {
		t.Fatalf("unexpected lines: %v", bad)
	}
}

// TestTamperedGroupFails: change the group in the recorded ServerHello. The
// records still decrypt (the keys come from the secret), but the signature
// no longer verifies, because it covers the ServerHello.
func TestTamperedGroupFails(t *testing.T) {
	ts, tc, kl, _ := capture(t, &tls.Config{Certificates: []tls.Certificate{cert(t)}}, "")
	b := append([]byte{}, tc...)
	i := bytes.Index(b, []byte{0x00, 0x33}) // key_share extension type in the ServerHello
	if i < 0 || b[i+4] != 0x11 || b[i+5] != 0xEC {
		t.Fatal("key_share not found where expected")
	}
	b[i+4], b[i+5] = 0x00, 0x1D // claim X25519
	_, err := Verify(ts, b, kl.String())
	if err == nil || !strings.Contains(err.Error(), "CertificateVerify") {
		t.Fatalf("tampered group accepted: %v", err)
	}
	c := append([]byte{}, tc...)
	c[len(c)-20] ^= 1 // inside the encrypted flight
	if _, err := Verify(ts, c, kl.String()); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestRecordFormatAndClaim(t *testing.T) {
	srv := &tls.Config{Certificates: []tls.Certificate{cert(t)}}
	ts, tc, kl, _ := capture(t, srv, "")
	r := &Record{Target: Target{Host: "lab.test", Addr: "127.0.0.1", Port: 443, Region: "us-east-1", ProberVersion: "test", ObservedAt: time.Now().UTC()},
		Claim:    Claim{Group: 0x11EC, Version: 0x0304, Chain: ChainFingerprint(srv.Certificates[0].Certificate)},
		ToServer: ts, ToClient: tc, KeyLog: kl.String()}
	b, digest, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(b, digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Check(got); err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(append(b, ' '), digest); err == nil {
		t.Error("a changed object matched its digest")
	}
	if k := Key(KindFree, digest); func() bool { _, d, err := ParseKey(k); return err != nil || d != digest }() {
		t.Error("key does not round-trip")
	}
	wrong := *got
	wrong.Claim.Group = 0x001D
	if _, err := Check(&wrong); !errors.Is(err, ErrClaim) {
		t.Errorf("wrong group claim: %v", err)
	}
	wrong = *got
	wrong.Claim.Chain = ChainFingerprint(nil)
	if _, err := Check(&wrong); !errors.Is(err, ErrClaim) {
		t.Errorf("wrong chain claim: %v", err)
	}
	wrong = *got
	wrong.KeyLog += "CLIENT_TRAFFIC_SECRET_0 00 00\n"
	if _, err := Check(&wrong); err == nil {
		t.Error("a record holding an application secret passed")
	}
}

func TestUnsupportedSchemeIsNotAFailure(t *testing.T) {
	err := verifySig(nil, 0x0201, nil, nil) // rsa_pkcs1_sha1, never valid in TLS 1.3
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("%v", err)
	}
}

// FuzzVerify: a record can come from anyone, so arbitrary bytes must give an
// error or a result, never a panic, and a mutated record must not verify with
// a group different from the one the server signed.
func FuzzVerify(f *testing.F) {
	if os.Getenv("PQR_FUZZ_NO_NETWORK") != "" {
		f.Skip()
	}
	ts, tc, kl, _ := capture(f, &tls.Config{Certificates: []tls.Certificate{cert(f)}}, "")
	good, err := Verify(ts, tc, kl.String())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(tc)
	f.Add(tc[:len(tc)/2])
	f.Fuzz(func(t *testing.T, c []byte) {
		r, err := Verify(ts, c, kl.String())
		if err == nil && r.Group != good.Group {
			t.Fatalf("verified with group %#x, server signed %#x", r.Group, good.Group)
		}
	})
}
