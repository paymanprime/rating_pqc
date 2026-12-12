package offline

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/e4tls"
	"github.com/paymanprime/rating_pqc/probe/hello"
)

func cert(t *testing.T, rsaKey bool, name string) tls.Certificate {
	tpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(60 * 24 * time.Hour)}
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

// server stands for an internal endpoint; cfgFor picks the config per connection.
func server(t *testing.T, cfgFor func(n int) *tls.Config) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			cfg := cfgFor(int(n.Add(1)))
			go func() { tls.Server(c, cfg).Handshake(); c.Close() }()
		}
	}()
	return l.Addr().String()
}

type edSigner struct{ k ed25519.PrivateKey }

func (e edSigner) Alg() string                   { return "Ed25519" }
func (e edSigner) KeyID() string                 { return "offline-2028-01" }
func (e edSigner) Sign(m []byte) ([]byte, error) { return ed25519.Sign(e.k, m), nil }

type fixture struct {
	is      *Issuer
	verify  func(alg, kid string, msg, sig []byte) bool
	targets []Target
}

func setup(t *testing.T) *fixture {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	hyb := cert(t, false, "erp.internal.test")
	cls := cert(t, true, "hr.internal.test")
	p384 := cert(t, false, "pay.internal.test")
	sw := cert(t, false, "files.internal.test")
	return &fixture{
		is: &Issuer{Store: &e4tls.Memory{}, Signer: edSigner{priv}},
		verify: func(alg, kid string, msg, sig []byte) bool {
			return alg == "Ed25519" && kid == "offline-2028-01" && ed25519.Verify(pub, msg, sig)
		},
		targets: []Target{
			{Endpoint: "erp.internal.test", Addr: server(t, func(int) *tls.Config { return &tls.Config{Certificates: []tls.Certificate{hyb}} })},
			{Endpoint: "hr.internal.test", Addr: server(t, func(int) *tls.Config {
				return &tls.Config{Certificates: []tls.Certificate{cls}, CurvePreferences: []tls.CurveID{tls.X25519}}
			})},
			{Endpoint: "pay.internal.test", Addr: server(t, func(int) *tls.Config {
				return &tls.Config{Certificates: []tls.Certificate{p384}, CurvePreferences: []tls.CurveID{tls.CurveP384}}
			})},
			// Reconfigured between attempts: hybrid on the first, X25519 only after.
			{Endpoint: "files.internal.test", Addr: server(t, func(n int) *tls.Config {
				if n == 1 {
					return &tls.Config{Certificates: []tls.Certificate{sw}}
				}
				return &tls.Config{Certificates: []tls.Certificate{sw}, CurvePreferences: []tls.CurveID{tls.X25519}}
			})},
			{Endpoint: "old.internal.test", Addr: "127.0.0.1:1"}, // decommissioned: nothing listens
		},
	}
}

func prove(addr, name string, ch [32]byte) (*e4tls.Record, error) {
	return e4tls.Prove(addr, name, ch, 3*time.Second)
}

func TestBundle(t *testing.T) {
	f := setup(t)
	t0 := time.Now()
	bj, sig, err := f.is.Issue("s-payroll", "buyer", "t-bank1", f.targets, 2, 14*24*time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(bj, sig, "Ed25519", f.verify)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	log := Run(b, bj, prove, time.Now)
	file := Encode(log)
	t.Logf("bundle ran %d challenges in %v; run log %d bytes", len(log), time.Since(start).Round(time.Millisecond), len(file))
	up, err := Decode(file)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Accept(bj, sig, up, "Ed25519", f.verify, f.is.Store, t0.Add(10*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"erp.internal.test": "X25519MLKEM768", "hr.internal.test": "X25519", "pay.internal.test": "P-384", "files.internal.test": "X25519"}
	for _, r := range res {
		t.Logf("%-20s attempts %d, succeeded %d, group %-15v chain %v, grade E%d", r.Endpoint, r.Attempts, r.Succeeded, r.Group, r.Chain, r.Grade)
		if r.Endpoint == "old.internal.test" {
			if r.Succeeded != 0 {
				t.Error("unreachable endpoint succeeded")
			}
			continue
		}
		if r.Group.String() != want[r.Endpoint] || r.Grade != 4 || r.Succeeded != 2 {
			t.Errorf("%s: %+v", r.Endpoint, r)
		}
	}
	// Replay of the same upload: the challenges are spent.
	if _, err := Accept(bj, sig, up, "Ed25519", f.verify, f.is.Store, t0.Add(10*24*time.Hour)); err == nil {
		t.Error("replayed upload accepted")
	} else {
		t.Logf("replayed upload rejected: %v", err)
	}
}

func TestSupplierRunGradesE3(t *testing.T) {
	f := setup(t)
	bj, sig, _ := f.is.Issue("s-payroll", "supplier", "s-payroll", f.targets[:1], 1, 14*24*time.Hour, time.Now())
	b, _ := Open(bj, sig, "Ed25519", f.verify)
	res, err := Accept(bj, sig, Run(b, bj, prove, time.Now), "Ed25519", f.verify, f.is.Store, time.Now())
	if err != nil || res[0].Grade != 3 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestUploadRefuses(t *testing.T) {
	f := setup(t)
	t0 := time.Now()
	bj, sig, _ := f.is.Issue("s-payroll", "buyer", "t-bank1", f.targets[:3], 2, 14*24*time.Hour, t0)
	b, _ := Open(bj, sig, "Ed25519", f.verify)
	good := Run(b, bj, prove, time.Now)
	bj2, sig2, _ := f.is.Issue("s-payroll", "buyer", "t-bank1", f.targets[:3], 2, 14*24*time.Hour, t0)
	b2, _ := Open(bj2, sig2, "Ed25519", f.verify)
	other := Run(b2, bj2, prove, time.Now)
	rechain := func(l []Entry) []Entry {
		prev := Genesis(bj, b.ID)
		for i := range l {
			l[i].N, l[i].Prev = i+1, prev
			l[i].Hash = Link(prev, l[i])
			prev = l[i].Hash
		}
		return l
	}
	cp := func() []Entry {
		var c []Entry
		j, _ := json.Marshal(good)
		json.Unmarshal(j, &c)
		return c
	}
	// The operator's own challenge: a fresh random, a real handshake.
	var own [32]byte
	rand.Read(own[:])
	ownRec, err := e4tls.Prove(f.targets[0].Addr, f.targets[0].Endpoint, own, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tamperedBatch := strings.Replace(string(bj), "erp.internal.test", "erp2.internal.test", 1)
	cases := []struct {
		name       string
		batch, sig []byte
		log        []Entry
		at         time.Time
		want       string
	}{
		{"one attempt left out, log re-chained", bj, sig, func() []Entry { l := cp(); return rechain(append(l[:1], l[2:]...)) }(), t0, "not accounted for"},
		{"entries reordered", bj, sig, func() []Entry { l := cp(); l[0], l[1] = l[1], l[0]; return l }(), t0, "chain broken"},
		{"a record moved to another endpoint's entry", bj, sig, func() []Entry { l := cp(); l[2].Record = l[0].Record; return rechain(l) }(), t0, "does not answer its challenge"},
		{"an entry relabelled to another endpoint", bj, sig, func() []Entry { l := cp(); l[2].Endpoint = l[0].Endpoint; return rechain(l) }(), t0, "challenge belongs to"},
		{"the operator's own challenge", bj, sig, func() []Entry {
			l := cp()
			l[0].Record = ownRec
			l[0].Challenge = strings.Repeat("0", 0) + hexOf(own)
			return rechain(l)
		}(), t0, "challenge not in this batch"},
		{"log of another batch", bj, sig, other, t0, "chain broken"},
		{"batch edited", []byte(tamperedBatch), sig, good, t0, "missing or changed"},
		{"another batch under this signature", bj2, sig, good, t0, "missing or changed"},
		{"batch signed by another key", bj, func() []byte {
			_, k, _ := ed25519.GenerateKey(rand.Reader)
			o := &Issuer{Store: &e4tls.Memory{}, Signer: edSigner{k}}
			_, s, _ := o.Issue("s-payroll", "buyer", "t-bank1", f.targets[:3], 2, 14*24*time.Hour, t0)
			return s
		}(), good, t0, "no valid Ed25519 signature"},
		{"uploaded after the deadline", bj, sig, good, t0.Add(22 * 24 * time.Hour), "deadline"},
	}
	for _, c := range cases {
		_, err := Accept(c.batch, c.sig, c.log, "Ed25519", f.verify, &e4tls.Memory{}, c.at)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v", c.name, err)
		} else {
			t.Logf("%-42s rejected: %v", c.name, err)
		}
	}
	// The untouched log still passes against the real store.
	if _, err := Accept(bj, sig, good, "Ed25519", f.verify, f.is.Store, t0); err != nil {
		t.Errorf("untouched log: %v", err)
	}
}

func hexOf(v [32]byte) string {
	const h = "0123456789abcdef"
	s := make([]byte, 64)
	for i, x := range v {
		s[2*i], s[2*i+1] = h[x>>4], h[x&15]
	}
	return string(s)
}

var _ = hello.X25519
