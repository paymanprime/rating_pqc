package panel

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/lab"
	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/denylist"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/probe/prober"
	"github.com/paymanprime/rating_pqc/probe/ratelimit"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

type allow struct{}

func (allow) MayProbe(time.Time) bool               { return true }
func (allow) CheckName(string, time.Time) error     { return nil }
func (allow) CheckAddr(netip.Addr, time.Time) error { return nil }
func (allow) Status(time.Time) denylist.Status      { return denylist.Status{Serial: 1} }

type mem struct {
	mu   sync.Mutex
	objs map[string][]byte
}

func (m *mem) Put(_ context.Context, k, _ string, b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.objs == nil {
		m.objs = map[string][]byte{}
	}
	m.objs[k] = b
	return nil
}
func (m *mem) PutRecord(ctx context.Context, k string, b []byte) error { return m.Put(ctx, k, "", b) }

func (m *mem) under(prefix string) [][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out [][]byte
	for k, b := range m.objs {
		if strings.HasPrefix(k, prefix) {
			out = append(out, b)
		}
	}
	return out
}

func TestShadowRunsThroughTheProber(t *testing.T) {
	p, err := lab.New("lab.test", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() { _ = p.ServeTLS(ln) }()
	d := &net.Dialer{}
	dial := func(ctx context.Context, n, _ string) (net.Conn, error) {
		return d.DialContext(ctx, n, ln.Addr().String())
	}
	st := &mem{}
	pr := &prober.Prober{Region: "us-east-1", ProbeHost: "i-test", SourceAddr: "203.0.113.9", Store: st, Guard: allow{},
		Limiter: ratelimit.New(ratelimit.Limits{PerVHost: time.Millisecond, PerAddr: time.Millisecond, PerCDNAddr: time.Millisecond, InFlight: 8}),
		TLS:     &tlsprobe.Prober{Dial: dial, HandshakeTimeout: 2 * time.Second}, Codec: &codecprobe.Runner{Dial: dial, AnswerTimeout: 2 * time.Second}}
	var anchors []classify.Anchor
	for _, c := range p.Anchors {
		anchors = append(anchors, classify.Anchor{Cert: c, EnforceExpiry: true, EnforceConstraints: true})
	}
	collect := func(run Shadow) Run {
		out := Run{}
		for _, b := range st.under(ResultPrefix(run, "us-east-1")) {
			var r probemsg.Result
			if err := json.Unmarshal(b, &r); err != nil {
				t.Fatal(err)
			}
			out.Merge(FromResult(r, anchors, time.Now()))
		}
		return out
	}
	addr := netip.MustParseAddr("198.51.100.7")
	for _, run := range []Shadow{
		{RunID: "00000000-6f3a-4a52-9d1e-1f2a3b4c5d6e", ProbeSet: probemsg.ProbeSetR01},
		{RunID: "00000000-6f3a-4a52-9d1e-1f2a3b4c5d6f", V1: true},
	} {
		for i, h := range []string{"l10.lab.test", "l16.lab.test"} {
			g := ShadowGroup(run, i, h, addr, "us-east-1", time.Now())
			if err := g.Validate(); err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(g)
			if err := pr.Handle(context.Background(), b); err != nil {
				t.Fatal(err)
			}
		}
		got := collect(run)
		l10, l16 := got["l10.lab.test"], got["l16.lab.test"]
		if l10[FieldVersion] != "1.3" || l10[FieldGroup] != "X25519MLKEM768" || l10[FieldChain] != "A" {
			t.Errorf("%v l10: %v", run.V1, l10)
		}
		if !strings.HasPrefix(l16[FieldVersion], "failed") {
			t.Errorf("%v l16: %v", run.V1, l16)
		}
		if run.V1 {
			if _, ok := l10[FieldP4]; ok || len(st.under("results-shadow/groups/us-east-1/"+run.RunID)) != 0 {
				t.Errorf("a version 1 run produced R0.1 fields or shadow results: %v", l10)
			}
			continue
		}
		if l10[FieldP4] != "retries-for-hybrid" || l10[FieldDrop] != "none" || l10[FieldDraft] != "false" || l16[FieldDrop] != "split" {
			t.Errorf("R0.1 fields: l10 %v, l16 %v", l10, l16)
		}
		t.Logf("l10 %v\n    l16 %v", l10, l16)
	}
}

type sent struct {
	mu sync.Mutex
	gs []probemsg.Group
}

func (s *sent) Send(_ context.Context, _ string, g probemsg.Group) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gs = append(s.gs, g)
	return nil
}

func TestSendInterleavesAndSpreads(t *testing.T) {
	prod, cand := &sent{}, &sent{}
	runs := []Shadow{{RunID: "a", Sender: prod, ProbeSet: probemsg.ProbeSetR01}, {RunID: "b", Sender: cand, ProbeSet: probemsg.ProbeSetR01}}
	var slept []time.Duration
	resolve := func(_ context.Context, h string) ([]netip.Addr, error) {
		if h == "gone.example" {
			return nil, nil
		}
		return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
	}
	var logged []string
	err := Send(context.Background(), []string{"a.example", "gone.example", "b.example"}, runs, "us-east-1", resolve, 3*time.Hour, 2*time.Minute,
		func(d time.Duration) { slept = append(slept, d) }, func(f string, a ...any) { logged = append(logged, f) })
	if err != nil {
		t.Fatal(err)
	}
	if len(prod.gs) != 2 || len(cand.gs) != 2 || len(logged) != 1 {
		t.Fatalf("%d production, %d candidate groups, %d skipped", len(prod.gs), len(cand.gs), len(logged))
	}
	if prod.gs[0].Targets[0].Host != "a.example" || cand.gs[0].Targets[0].Host != "a.example" || !prod.gs[0].Shadow || prod.gs[0].GroupID < GroupBase {
		t.Errorf("groups: %+v", prod.gs[0])
	}
	if len(slept) < 2 || slept[0] != 2*time.Minute || slept[1] < 50*time.Minute {
		t.Errorf("sleeps %v: the gap between runs, then the rest of each hour-long slot", slept)
	}
}

func TestBuild(t *testing.T) {
	screen := Run{}
	var cands []Ranked
	add := func(host string, rank int, f map[string]string) {
		cands = append(cands, Ranked{host, rank})
		screen[host] = f
	}
	for i := 0; i < 450; i++ { // three in four negotiate TLS 1.3: 337, one of them excluded
		v := "1.3"
		if i%4 == 0 {
			v = "1.2"
		}
		add("top"+itoa(i)+".example", i+1, map[string]string{FieldVersion: v})
	}
	kinds := []map[string]string{
		{FieldVersion: "1.3", FieldGroup: "X25519MLKEM768", FieldP4: "prefers-hybrid"},
		{FieldVersion: "1.3", FieldGroup: "X25519", FieldP4: "no-hybrid"},
		{FieldVersion: "1.3", FieldGroup: "X25519MLKEM768", FieldP4: "retries-for-hybrid"},
		{FieldVersion: "failed: reset"},
	}
	for i := 0; i < 400; i++ {
		k := kinds[i%4]
		if i%4 == 3 && i > 40 {
			k = kinds[1] // few failing hosts: the stratum is topped up from the others
		}
		add("low"+itoa(i)+".example", 10000+i*100, k)
	}
	m := Build(cands, screen, map[string]bool{"top1.example": true}, 7)
	counts := map[string]int{}
	for _, x := range m {
		counts[x.Stratum]++
		if x.Host == "top1.example" {
			t.Error("an excluded host is on the panel")
		}
	}
	// Ten failing hosts exist; the 40 places they leave are topped up from the other strata.
	if len(m) != 500 || counts[StratumTop] != 300 || counts[StratumFailing] != 10 || counts[StratumHybrid] < 50 || counts[StratumClassical] < 50 {
		t.Errorf("%d members: %v", len(m), counts)
	}
	again := Build(cands, screen, map[string]bool{"top1.example": true}, 7)
	for i := range m {
		if m[i] != again[i] {
			t.Fatal("Build is not deterministic for a seed")
		}
	}
}

func itoa(i int) string { return strconv.Itoa(i) }
