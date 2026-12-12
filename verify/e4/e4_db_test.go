package e4

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/e4tls"
	"github.com/paymanprime/rating_pqc/probe/sshprobe"
	"github.com/paymanprime/rating_pqc/store/storetest"
	"github.com/paymanprime/rating_pqc/tenancy"
)

const (
	supA   = "51515151-0000-4000-8000-000000000001"
	tenant = "aaaaaaaa-0000-4000-8000-000000000001"
)

func tlsServer(t *testing.T, key any, curves ...tls.CurveID) string {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "sftp.payroll.example"},
		DNSNames: []string{"sftp.payroll.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	var pub any
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	case ed25519.PrivateKey:
		pub = k.Public()
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, CurvePreferences: curves}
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

type env struct {
	su, app *sql.DB
	svc     *Service
	stored  map[string][]byte
	rescore []string
}

func setup(t *testing.T) *env {
	t.Helper()
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	for _, q := range []string{
		`INSERT INTO pqr.tenant (id, name) VALUES ('` + tenant + `', 'Bank A')`,
		`INSERT INTO pqr.supplier (id, name, domain) VALUES ('` + supA + `', 'Payroll', 'payroll.example')`,
		`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ('` + tenant + `', '` + supA + `', 1)`,
	} {
		if _, err := su.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	e := &env{su: su, app: app, stored: map[string][]byte{}}
	e.svc = &Service{DB: app, Store: func(_ context.Context, k string, b []byte) error { e.stored[k] = b; return nil },
		Rescore: func(_ context.Context, _ *sql.Tx, s string) error { e.rescore = append(e.rescore, s); return nil }}
	return e
}

// issue gets a challenge as the supplier would, from its portal.
func (e *env) issue(t *testing.T, p tenancy.Principal, protocol, host string, port int) []byte {
	t.Helper()
	var v []byte
	err := tenancy.Tx(context.Background(), e.app, p, func(tx *sql.Tx) error {
		var err error
		v, _, _, err = Issue(context.Background(), tx, supA, protocol, host, port)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

var supplier = tenancy.Principal{Supplier: supA, User: "c1000000-0000-4000-8000-0000000000c1", Role: tenancy.Supplier, Actor: "user:x"}

func TestTLSEvidence(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	addr := tlsServer(t, k)
	_, port, _ := SplitAddr(addr, 0)
	v := e.issue(t, supplier, "tls", "SFTP.payroll.example", port)
	var c [32]byte
	copy(c[:], v)
	rec, err := e4tls.Prove(addr, "sftp.payroll.example", c, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(Upload{V: UploadVersion, Protocol: "tls", Addr: addr, TLS: rec, Container: "test"})
	res, err := e.svc.Check(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Passed || res.KEX != "X25519MLKEM768" || res.Endpoint != "sftp.payroll.example" || res.Label != Label || len(e.rescore) != 1 {
		t.Fatalf("%+v, rescored %v", res, e.rescore)
	}
	var obs string
	var passed bool
	_ = e.su.QueryRow(`SELECT passed, observation->>'class' FROM pqr.handshake_evidence WHERE id = $1`, res.ID).Scan(&passed, &obs)
	if !passed || !strings.HasPrefix(obs, "tls|hybrid:X25519MLKEM768|ecdsa P-256") || len(e.stored) != 1 {
		t.Errorf("stored %v %q, %d uploads kept", passed, obs, len(e.stored))
	}
	// The same record again: the challenge is spent.
	if _, err := e.svc.Check(ctx, raw); !errors.Is(err, ErrRefused) {
		t.Errorf("replay: %v", err)
	}
	// A record for another name than the challenge's is refused: the
	// challenge is bound to its name, so nothing is spent.
	v = e.issue(t, supplier, "tls", "api.payroll.example", port)
	copy(c[:], v)
	rec, _ = e4tls.Prove(addr, "sftp.payroll.example", c, 5*time.Second)
	raw, _ = json.Marshal(Upload{V: UploadVersion, Protocol: "tls", Addr: addr, TLS: rec})
	if _, err := e.svc.Check(ctx, raw); !errors.Is(err, ErrRefused) {
		t.Errorf("wrong name: %v", err)
	}
	// A server limited to P-384 (by retry), with an Ed25519 leaf; and outside
	// probes that hold a classical group for the endpoint disagree.
	_, ek, _ := ed25519.GenerateKey(rand.Reader)
	addr2 := tlsServer(t, ek, tls.CurveP384)
	_, port2, _ := SplitAddr(addr2, 0)
	if _, err := e.su.Exec(`INSERT INTO pqr.target (host, port, protocol) VALUES ('sftp.payroll.example', $1, 'tls')`, port2); err != nil {
		t.Fatal(err)
	}
	_, _ = e.su.Exec(`INSERT INTO pqr.observation_state (target_id, class) SELECT id, 'tls|classical:X25519|ecdsa P-256' FROM pqr.target`)
	v = e.issue(t, tenancy.Principal{Tenant: tenant, User: "a0000000-0000-4000-8000-0000000000a1", Role: tenancy.Owner, Actor: "user:o"},
		"tls", "sftp.payroll.example", port2)
	copy(c[:], v)
	rec, err = e4tls.Prove(addr2, "sftp.payroll.example", c, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(Upload{V: UploadVersion, Protocol: "tls", Addr: addr2, TLS: rec})
	res, err = e.svc.Check(ctx, raw)
	if err != nil || !res.Passed || res.KEX != "P-384" || !res.Retried || res.Agrees == nil || *res.Agrees {
		t.Fatalf("P-384 with an Ed25519 leaf: %+v %v", res, err)
	}
	var ten sql.NullString
	_ = e.su.QueryRow(`SELECT tenant_id::text FROM pqr.handshake_evidence WHERE id = $1`, res.ID).Scan(&ten)
	if ten.String != tenant {
		t.Errorf("a buyer's challenge stored for tenant %q", ten.String)
	}
	// Garbage never gets as far as the database.
	for _, bad := range []string{`{}`, `{"v":1,"protocol":"tls","addr":"x:1"}`, `{"v":2}`, strings.Repeat("x", MaxUpload+1)} {
		if _, err := e.svc.Check(ctx, []byte(bad)); !errors.Is(err, ErrRefused) {
			t.Errorf("%.30q: %v", bad, err)
		}
	}
}

// sshd starts the system's OpenSSH server; the test is skipped without it.
func sshd(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("sshd")
	if err != nil {
		if bin, err = exec.LookPath("/usr/sbin/sshd"); err != nil {
			t.Skip("no sshd")
		}
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %v %s", err, out)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	_, port, _ := net.SplitHostPort(addr)
	cfg := filepath.Join(dir, "sshd_config")
	_ = os.WriteFile(cfg, []byte("Port "+port+"\nListenAddress 127.0.0.1\nHostKey "+key+"\nPidFile "+filepath.Join(dir, "pid")+
		"\nUsePAM no\nStrictModes no\n"), 0o600)
	cmd := exec.Command(bin, "-D", "-e", "-f", cfg)
	if err := cmd.Start(); err != nil {
		t.Skipf("sshd: %v", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() }) //nolint:errcheck
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return addr
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Skip("sshd did not start")
	return ""
}

func TestSSHEvidence(t *testing.T) {
	e := setup(t)
	addr := sshd(t)
	host, port, _ := SplitAddr(addr, 0)
	v := e.issue(t, supplier, "ssh", host, port)
	var c [16]byte
	copy(c[:], v)
	rec, err := sshprobe.Prove(addr, c, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(Upload{V: UploadVersion, Protocol: "ssh", Addr: addr, SSH: rec})
	res, err := e.svc.Check(context.Background(), raw)
	if err != nil || !res.Passed || res.HostKey != "ssh-ed25519" || len(res.Offer) == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	var cls string
	_ = e.su.QueryRow(`SELECT observation->>'class' FROM pqr.handshake_evidence WHERE id = $1`, res.ID).Scan(&cls)
	if !strings.HasPrefix(cls, "ssh|") || !strings.HasSuffix(cls, "|ssh-ed25519") {
		t.Errorf("observation %q", cls)
	}
	// A record whose offer was edited is refused, and stored as refused.
	v = e.issue(t, supplier, "ssh", host, port)
	copy(c[:], v)
	rec, _ = sshprobe.Prove(addr, c, 5*time.Second)
	rec.IS = append([]byte{}, rec.IS...)
	rec.IS[30] ^= 1
	raw, _ = json.Marshal(Upload{V: UploadVersion, Protocol: "ssh", Addr: addr, SSH: rec})
	res, err = e.svc.Check(context.Background(), raw)
	if err != nil || res.Passed || res.Reason == "" {
		t.Fatalf("edited offer: %+v %v", res, err)
	}
}
