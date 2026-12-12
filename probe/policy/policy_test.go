package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/hello"
)

var (
	X  = hello.X25519
	HY = hello.X25519MLKEM768
	SH = hello.KindServerHello
	RT = hello.KindHelloRetryRequest
	AL = hello.KindAlert
)

func a(k hello.Kind, g hello.Group) Answer { return Answer{Kind: k, Group: g} }
func al(d byte) Answer                     { return Answer{Kind: AL, Alert: d} }

// conditions are the decision table's rows, in order, written out separately
// from Classify so the two can be compared.
var conditions = []func(Obs) bool{
	func(o Obs) bool { return sh(o.H1, hybrid) && sh(o.H2, hybrid) && failure(o.C) },
	func(o Obs) bool { return sh(o.H1, hybrid) && sh(o.H2, hybrid) && hrr(o.H3, hybrid) && classical(o.C) },
	func(o Obs) bool {
		return sh(o.H1, hybrid) && sh(o.H2, hybrid) && sh(o.H3, hello.X25519) && classical(o.C)
	},
	func(o Obs) bool { return sh(o.H1, hybrid) && sh(o.H2, hello.X25519) && classical(o.C) },
	func(o Obs) bool { return sh(o.H1, hello.X25519) && hrr(o.H4, hybrid) },
	func(o Obs) bool { return sh(o.H1, hello.X25519) && failure(o.H4) },
}

func TestTable(t *testing.T) {
	cases := []struct {
		o    Obs
		want Class
	}{
		{Obs{a(SH, HY), a(SH, HY), a(RT, HY), a(RT, HY), al(40)}, Required},
		{Obs{a(SH, HY), a(SH, HY), a(RT, HY), a(RT, HY), a(SH, X)}, RetriesForPQ},
		{Obs{a(SH, HY), a(SH, HY), a(SH, X), a(RT, HY), a(SH, X)}, PrefersPQ},
		{Obs{a(SH, HY), a(SH, X), a(SH, X), a(RT, HY), a(SH, X)}, ClientLed},
		{Obs{a(SH, X), a(SH, X), a(SH, X), a(RT, HY), a(SH, X)}, ClassicalFirst},
		{Obs{a(SH, X), a(SH, X), a(SH, X), al(40), a(SH, X)}, NoHybrid},
		{Obs{Answer{}, a(SH, HY), a(SH, HY), a(RT, HY), a(SH, X)}, Inconclusive},        // H1 timed out
		{Obs{a(SH, HY), a(SH, HY), a(SH, X), a(RT, HY), Answer{}}, Inconclusive},        // control missing
		{Obs{a(SH, hello.P256), a(SH, X), a(SH, X), a(RT, HY), a(SH, X)}, Inconclusive}, // odd group
	}
	for i, c := range cases {
		if got := Classify(c.o); got != c.want {
			t.Errorf("case %d: %s, want %s", i, got, c.want)
		}
	}
}

// TestExclusive enumerates every combination of plausible answers and checks
// that at most one specific class's condition holds for each.
func TestExclusive(t *testing.T) {
	answers := []Answer{{}, a(SH, HY), a(SH, X), a(RT, HY), a(RT, X), al(40), al(47)}
	conds := conditions
	n, overlaps := 0, 0
	for _, h1 := range answers {
		for _, h2 := range answers {
			for _, h3 := range answers {
				for _, h4 := range answers {
					for _, c := range answers {
						o := Obs{h1, h2, h3, h4, c}
						k := 0
						for _, f := range conds {
							if f(o) {
								k++
							}
						}
						n++
						if k > 1 {
							overlaps++
						}
					}
				}
			}
		}
	}
	t.Logf("%d answer combinations; %d where two specific classes would both apply", n, overlaps)
	if n != 16807 {
		t.Fatalf("enumerated %d combinations, want 7^5 = 16,807", n)
	}
	if overlaps != 0 {
		t.Fatalf("%d combinations satisfy two class conditions", overlaps)
	}
}

// TestConditionsMatchClassify: the exclusivity test checks a copy of the
// conditions; this checks the copy against Classify on every combination.
func TestConditionsMatchClassify(t *testing.T) {
	answers := []Answer{{}, a(SH, HY), a(SH, X), a(RT, HY), a(RT, X), al(40), al(47)}
	classes := []Class{Required, RetriesForPQ, PrefersPQ, ClientLed, ClassicalFirst, NoHybrid}
	for _, h1 := range answers {
		for _, h2 := range answers {
			for _, h3 := range answers {
				for _, h4 := range answers {
					for _, c := range answers {
						o := Obs{h1, h2, h3, h4, c}
						want := Inconclusive
						for i, f := range conditions {
							if f(o) {
								want = classes[i]
								break
							}
						}
						if got := Classify(o); got != want {
							t.Fatalf("%+v: Classify %s, conditions %s", o, got, want)
						}
					}
				}
			}
		}
	}
}

func cert(t *testing.T) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tm := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tm, tm, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func ask(t *testing.T, cfg *tls.Config, groups, shares []hello.Group) Answer {
	t.Helper()
	h, err := hello.Build(hello.Spec{ServerName: "lab.test", Versions: []uint16{hello.VersionTLS13}, Groups: groups, Shares: shares})
	if err != nil {
		t.Fatal(err)
	}
	c, s := net.Pipe()
	go func() { _ = tls.Server(s, cfg).Handshake(); _ = s.Close() }()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(h.Record); err != nil {
		return Answer{}
	}
	f, err := hello.Read(c)
	if err != nil {
		return Answer{}
	}
	return Answer{Kind: f.Kind, Group: f.Group, Alert: f.AlertDesc}
}

func observe(t *testing.T, cfg *tls.Config) Obs {
	cl := []hello.Group{X, hello.P256, hello.P384}
	return Obs{
		H1: ask(t, cfg, []hello.Group{HY, X}, []hello.Group{HY, X}),
		H2: ask(t, cfg, []hello.Group{X, HY}, []hello.Group{X, HY}),
		H3: ask(t, cfg, []hello.Group{HY, X}, []hello.Group{X}),
		H4: ask(t, cfg, []hello.Group{HY}, nil),
		C:  ask(t, cfg, cl, []hello.Group{X}),
	}
}

// clientFirst is a lab server that allows only the group the client lists
// first, so it follows the client's preference by construction (lab 14, port 2).
func clientFirst(c tls.Certificate) *tls.Config {
	return &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{c}, CurvePreferences: h.SupportedCurves[:1]}, nil
	}}
}

// TestGoServers runs the full P4 set against four Go server configurations.
func TestGoServers(t *testing.T) {
	c := cert(t)
	cases := []struct {
		name string
		cfg  *tls.Config
		want Class
	}{
		{"Go defaults", &tls.Config{Certificates: []tls.Certificate{c}}, RetriesForPQ},
		{"Go, X25519 only", &tls.Config{Certificates: []tls.Certificate{c}, CurvePreferences: []tls.CurveID{tls.X25519}}, NoHybrid},
		{"Go, hybrid only", &tls.Config{Certificates: []tls.Certificate{c}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, Required},
		{"Go, client's first", clientFirst(c), ClientLed},
	}
	for _, k := range cases {
		o := observe(t, k.cfg)
		got := Classify(o)
		if got != k.want {
			t.Errorf("%s: %s, want %s (%+v)", k.name, got, k.want, o)
		} else {
			t.Logf("ok  %-18s -> %s", k.name, got)
		}
	}
}
