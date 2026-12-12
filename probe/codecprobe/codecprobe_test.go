package codecprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/policy"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

func cert(t testing.TB) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tm := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab.test"}, DNSNames: []string{"lab.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tm, tm, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// listen serves each connection with h on a loopback TCP port.
func listen(t *testing.T, h func(net.Conn)) tlsprobe.Target {
	t.Helper()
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
			go h(c)
		}
	}()
	ap := netip.MustParseAddrPort(ln.Addr().String())
	return tlsprobe.Target{Addr: ap.Addr(), Port: ap.Port(), SNI: "lab.test"}
}

func tlsServer(t *testing.T, cfg *tls.Config) tlsprobe.Target {
	return listen(t, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		s := tls.Server(c, cfg)
		_ = s.Handshake()
		_ = s.Close()
	})
}

var open = &Runner{Dial: tlsprobe.GuardedDial(func(netip.Addr) error { return nil }, time.Second), AnswerTimeout: 2 * time.Second}
var p1 = &tlsprobe.Prober{Dial: tlsprobe.GuardedDial(func(netip.Addr) error { return nil }, time.Second), HandshakeTimeout: 2 * time.Second}

func p1c(t tlsprobe.Target) P1 {
	r := p1.Run(context.Background(), tlsconfig.P1c, t)
	return P1{Outcome: r.Outcome, Group: r.CurveID}
}

func classifyServer(t *testing.T, tg tlsprobe.Target) (policy.Class, map[string]*Observation) {
	by := map[string]*Observation{}
	for _, n := range Hellos([]string{JobP4}) {
		o := open.Run(context.Background(), n, tg)
		by[n] = &o
	}
	return ClassifyP4(by, p1c(tg)), by
}

// TestP4AgainstGoServers: the four Go configurations of the plan, end to end
// through the runner, over TCP, with P1c from Stage 1 as the control.
func TestP4AgainstGoServers(t *testing.T) {
	c := cert(t)
	clientFirst := &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{c}, CurvePreferences: h.SupportedCurves[:1]}, nil
	}}
	cases := []struct {
		name string
		cfg  *tls.Config
		want policy.Class
	}{
		{"Go defaults", &tls.Config{Certificates: []tls.Certificate{c}}, policy.RetriesForPQ},
		{"Go, X25519 only", &tls.Config{Certificates: []tls.Certificate{c}, CurvePreferences: []tls.CurveID{tls.X25519}}, policy.NoHybrid},
		{"Go, hybrid only", &tls.Config{Certificates: []tls.Certificate{c}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, policy.Required},
		{"Go, client's first", clientFirst, policy.ClientLed},
		{"Go, TLS 1.2 only", &tls.Config{Certificates: []tls.Certificate{c}, MaxVersion: tls.VersionTLS12}, policy.Inconclusive},
	}
	for _, k := range cases {
		got, by := classifyServer(t, tlsServer(t, k.cfg))
		if got != k.want {
			t.Errorf("%s: %s, want %s", k.name, got, k.want)
			for n, o := range by {
				t.Logf("  %s: %s %s group %04X alert %d %s", n, o.Outcome, o.Kind, o.Group, o.Alert, o.Error)
			}
			continue
		}
		t.Logf("ok  %-20s -> %s", k.name, got)
	}
}

func TestDropTable(t *testing.T) {
	A, L, U := Answered, LostIt, Unknown
	cases := []struct {
		sc, lc, lh Status
		want       DropFinding
	}{
		{A, A, A, DropNone},
		{A, L, L, DropSplit},
		{A, A, L, DropPQLost},
		{A, L, A, DropInconsistent},
		{L, A, A, DropNotMeasured},
		{L, L, L, DropNotMeasured},
		{U, A, A, DropNotMeasured},
		{A, U, A, DropNotMeasured},
		{A, A, U, DropNotMeasured},
	}
	for _, c := range cases {
		if got := Drop(c.sc, c.lc, c.lh); got != c.want {
			t.Errorf("Drop(%d,%d,%d) = %s, want %s", c.sc, c.lc, c.lh, got, c.want)
		}
	}
}

func TestCombineRegions(t *testing.T) {
	cases := []struct{ a, b, want DropFinding }{
		{DropNone, "", DropNone},
		{DropNotMeasured, "", DropNotMeasured},
		{DropSplit, DropSplit, DropSplit},
		{DropPQLost, DropPQLost, DropPQLost},
		{DropSplit, DropNone, DropNone},
		{DropPQLost, DropNone, DropNone},
		{DropSplit, DropPQLost, DropInconclusive},
		{DropSplit, DropNotMeasured, DropInconclusive},
		{DropInconsistent, DropInconsistent, DropInconclusive},
		{DropInconsistent, DropNone, DropNone},
	}
	for _, c := range cases {
		if got := CombineRegions(c.a, c.b); got != c.want {
			t.Errorf("CombineRegions(%s, %s) = %s, want %s", c.a, c.b, got, c.want)
		}
	}
}

func TestP2Rules(t *testing.T) {
	g := hello.X25519MLKEM768
	ans := func(kind string, grp uint16, alert int, version uint16) *Observation {
		return &Observation{Outcome: Answer, Kind: kind, Group: grp, Alert: alert, Version: version}
	}
	first := []struct {
		g    hello.Group
		o    *Observation
		want Support
	}{
		{g, ans(KindRetry, uint16(g), 0, hello.VersionTLS13), Supported},
		{g, ans(KindServerHello, 0, 0, hello.VersionTLS12), TLS13NotUsed},
		{g, ans(KindAlert, 0, 40, 0), NotSupported},
		{g, ans(KindAlert, 0, 47, 0), SupportNeeded},
		{g, ans(KindAlert, 0, 50, 0), SupportNeeded},
		{g, ans(KindAlert, 0, 109, 0), SupportNeeded},
		{g, &Observation{Outcome: ProtocolError}, SupportNeeded},
		{g, &Observation{Outcome: Lost, Lost: LostTimeout}, SupportRetry},
		{g, &Observation{Outcome: Lost, Lost: LostReset}, SupportRetry},
		{hello.FFDHE2048, ans(KindAlert, 0, 47, 0), SupportUnknown}, // no real-share retry for finite-field groups
		{g, ans(KindAlert, 0, 70, 0), SupportUnknown},
		{g, &Observation{Outcome: tlsprobe.Refused}, SupportUnknown},
	}
	for i, c := range first {
		if got := InferFirst(c.g, c.o); got != c.want {
			t.Errorf("first %d: %s, want %s", i, got, c.want)
		}
	}
	retry := []struct {
		o    *Observation
		want Support
	}{
		{ans(KindServerHello, uint16(g), 0, hello.VersionTLS13), Supported},
		{ans(KindAlert, 0, 40, 0), NotSupported},
		{ans(KindAlert, 0, 47, 0), SupportUnknown},
		{ans(KindServerHello, uint16(hello.X25519), 0, hello.VersionTLS13), SupportUnknown},
		{&Observation{Outcome: Lost}, SupportUnknown},
	}
	for i, c := range retry {
		if got := InferRetry(g, c.o); got != c.want {
			t.Errorf("retry %d: %s, want %s", i, got, c.want)
		}
	}
	if CombineP2Regions(SupportRetry, Supported) != Supported || CombineP2Regions(SupportRetry, SupportRetry) != SupportUnknown ||
		CombineP2Regions(NotSupported, Supported) != NotSupported {
		t.Error("CombineP2Regions")
	}
	for _, g := range P2Groups {
		for _, share := range []bool{false, true} {
			if share && !canShare(g) {
				continue
			}
			n := P2Name(g, share)
			if gg, sh, ok := parseP2Name(n); !ok || gg != g || sh != share {
				t.Errorf("P2 name %s does not round-trip", n)
			}
		}
	}
	if _, _, ok := parseP2Name("P2-0100-share"); ok {
		t.Error("a finite-field share retry must not exist")
	}
}

// defaultGroups are the groups a Go server enables by default: exactly those
// Go's default client offer lists.
func defaultGroups(t *testing.T) map[uint16]bool {
	h, err := tlsconfig.Capture(context.Background(), &tls.Config{ServerName: "defaults.invalid", InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	m := map[uint16]bool{}
	for _, g := range h.SupportedGroups {
		m[g] = true
	}
	return m
}

// TestP2AgainstGoServer: P2 finds exactly the groups Go's server enables by default.
func TestP2AgainstGoServer(t *testing.T) {
	tg := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{cert(t)}})
	n := 0
	obs, res := open.RunP2(context.Background(), tg, func(context.Context) (func(), error) { n++; return func() {}, nil })
	if n != len(obs) || n > 22 {
		t.Errorf("%d grants for %d connections", n, len(obs))
	}
	for _, r := range res {
		g := hello.Group(r.Group)
		want := NotSupported
		if defaultGroups(t)[uint16(g)] {
			want = Supported
		}
		if r.Support != want {
			t.Errorf("%v: %s, want %s", g, r.Support, want)
		}
	}
	t.Logf("%d connections; supported: %v", len(obs), SupportedGroups(res))
}

func TestDraftAndT12(t *testing.T) {
	tg := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{cert(t)}})
	d := open.Run(context.Background(), Draft, tg)
	if DraftAccepted(&d) || d.Kind != KindAlert || d.Alert != 40 {
		t.Errorf("draft against a current Go server: %+v", d)
	}
	o := open.Run(context.Background(), T12, tg)
	if r := ReadT12(&o); !r.Served || !r.AlsoTLS13 {
		t.Errorf("TLS 1.2 hello: %+v %+v", r, o)
	}
	fake := Observation{Outcome: Answer, Kind: KindServerHello, Group: uint16(hello.X25519Kyber768D00), Version: hello.VersionTLS13}
	if !DraftAccepted(&fake) {
		t.Error("a ServerHello for 0x6399 must count as accepted")
	}
}

// TestLostAndBroken: how each failure is recorded.
func TestLostAndBroken(t *testing.T) {
	r := &Runner{Dial: open.Dial, AnswerTimeout: 300 * time.Millisecond}
	cases := []struct {
		name    string
		h       func(net.Conn)
		outcome string
		lost    string
	}{
		{"silent", func(c net.Conn) { time.Sleep(time.Second); c.Close() }, Lost, LostTimeout},
		{"closes", func(c net.Conn) { buf := make([]byte, 4096); _, _ = c.Read(buf); c.Close() }, Lost, LostClosed},
		{"resets", func(c net.Conn) {
			buf := make([]byte, 4096)
			_, _ = c.Read(buf)
			_ = c.(*net.TCPConn).SetLinger(0)
			c.Close()
		}, Lost, LostReset},
		{"HTTP answer", func(c net.Conn) {
			buf := make([]byte, 4096)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			c.Close()
		}, ProtocolError, ""},
		{"cut short", func(c net.Conn) {
			buf := make([]byte, 4096)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte{22, 3, 3, 0, 80, 2})
			c.Close()
		}, ProtocolError, ""},
	}
	for _, k := range cases {
		o := r.Run(context.Background(), H2, listen(t, k.h))
		if o.Outcome != k.outcome || o.Lost != k.lost {
			t.Errorf("%s: outcome %s lost %q (%s)", k.name, o.Outcome, o.Lost, o.Error)
		}
	}
	closed := tlsprobe.Target{Addr: netip.MustParseAddr("127.0.0.1"), Port: 1, SNI: "lab.test"}
	if o := r.Run(context.Background(), H2, closed); o.Outcome != tlsprobe.Refused || o.Answered() {
		t.Errorf("refused connect: %+v", o)
	}
}

// TestCodecGolden: every named hello's size and offer, for the host name
// "golden.test", against the reviewed table. The codec does not depend on
// Go's TLS stack, so one table serves every toolchain. A change here changes
// what operators see in their logs: update the method page with it.
func TestCodecGolden(t *testing.T) {
	type entry struct {
		Bytes int   `json:"bytes"`
		Offer Offer `json:"offer"`
	}
	got := map[string]entry{}
	names := append(Hellos([]string{JobP4, JobDrop, JobDraft, JobT12}), P2Name(hello.X25519MLKEM768, false), P2Name(hello.X25519MLKEM768, true), P2Name(hello.FFDHE2048, false))
	for _, n := range names {
		s, err := Spec(n, "golden.test")
		if err != nil {
			t.Fatal(err)
		}
		h, err := hello.Build(s)
		if err != nil {
			t.Fatal(err)
		}
		got[n] = entry{len(h.Record), offerOf(s)}
	}
	b, err := os.ReadFile("testdata/golden_hellos.json")
	if err != nil {
		out, _ := json.MarshalIndent(got, "", "  ")
		t.Fatalf("no golden file; observed:\n%s", out)
	}
	var want map[string]entry
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != len(got) {
		t.Errorf("golden has %d hellos, built %d", len(want), len(got))
	}
	for n, w := range want {
		g, ok := got[n]
		gb, _ := json.Marshal(g)
		wb, _ := json.Marshal(w)
		if !ok || string(gb) != string(wb) {
			t.Errorf("%s: built %s, golden %s", n, gb, wb)
		}
	}
}

// TestMethodHellos: the method page's sizes match what the codec sends.
func TestMethodHellos(t *testing.T) {
	ms := MethodHellos()
	if len(ms) != 6 {
		t.Fatalf("%d hellos", len(ms))
	}
	for _, m := range ms {
		s, _ := Spec(m.Name, "www.example-supplier.com")
		h, err := hello.Build(s)
		if err != nil {
			t.Fatal(err)
		}
		want := m.Fixed
		if want == 0 {
			want = m.Base + len("www.example-supplier.com")
		}
		if len(h.Record) != want || m.Purpose == "" {
			t.Errorf("%s: page says %d, codec sends %d", m.Name, want, len(h.Record))
		}
	}
}
