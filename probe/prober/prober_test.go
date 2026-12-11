package prober

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/aia"
	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/denylist"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/probe/ratelimit"
	"github.com/paymanprime/rating_pqc/probe/record"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

type fakeGuard struct {
	mu     sync.Mutex
	stale  bool
	names  map[string]bool
	prefix []netip.Prefix
}

func (g *fakeGuard) MayProbe(time.Time) bool { g.mu.Lock(); defer g.mu.Unlock(); return !g.stale }
func (g *fakeGuard) CheckName(n string, now time.Time) error {
	if !g.MayProbe(now) {
		return denylist.ErrNoCurrentList
	}
	if g.names[n] {
		return fmt.Errorf("%w: %s", denylist.ErrOptedOut, n)
	}
	return nil
}
func (g *fakeGuard) CheckAddr(a netip.Addr, now time.Time) error {
	if !g.MayProbe(now) {
		return denylist.ErrNoCurrentList
	}
	for _, p := range g.prefix {
		if p.Contains(a) {
			return fmt.Errorf("%w: %s", denylist.ErrOptedOut, a)
		}
	}
	return nil
}
func (g *fakeGuard) Status(time.Time) denylist.Status { return denylist.Status{Serial: 42} }

type memStore struct {
	mu   sync.Mutex
	objs map[string][]byte
}

func (s *memStore) Put(_ context.Context, k, _ string, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.objs == nil {
		s.objs = map[string][]byte{}
	}
	s.objs[k] = b
	return nil
}

func (s *memStore) PutRecord(ctx context.Context, k string, b []byte) error {
	s.mu.Lock()
	_, exists := s.objs[k]
	s.mu.Unlock()
	if exists {
		return nil // write once: the same digest is the same record
	}
	return s.Put(ctx, k, "application/json", b)
}

func (s *memStore) get(k string) []byte { s.mu.Lock(); defer s.mu.Unlock(); return s.objs[k] }

func (s *memStore) keys(prefix string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k := range s.objs {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	return out
}

func selfSigned(t *testing.T, names ...string) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tm := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tm, tm, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// newProber returns a prober whose handshakes all go to a local TLS server,
// whatever address a group names.
func newProber(t *testing.T) (*Prober, *memStore, *fakeGuard) {
	c := selfSigned(t, "a.probe.test", "b.probe.test", "c.probe.test")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsconfig.ServerConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &c, nil }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = conn.(*tls.Conn).Handshake(); conn.Close() }()
		}
	}()
	g := &fakeGuard{names: map[string]bool{}}
	st := &memStore{}
	d := &net.Dialer{}
	dial := func(ctx context.Context, n, _ string) (net.Conn, error) {
		return d.DialContext(ctx, n, ln.Addr().String())
	}
	p := &Prober{Region: "eu-west-2", ProbeHost: "i-test", SourceAddr: "203.0.113.9", Store: st, Guard: g,
		Limiter: ratelimit.New(ratelimit.Limits{PerVHost: 20 * time.Millisecond, PerAddr: 2 * time.Millisecond, PerCDNAddr: time.Millisecond, InFlight: 16}),
		TLS:     &tlsprobe.Prober{Dial: dial},
		Codec:   &codecprobe.Runner{Dial: dial, AnswerTimeout: 2 * time.Second}}
	return p, st, g
}

func group(targets ...string) probemsg.Group {
	g := probemsg.Group{V: 1, Kind: probemsg.KindProbe, CheckID: "6f1c2a90-1b2c-4d3e-8f00-123456789abc", GroupID: 7, Attempt: 1,
		Region: "eu-west-2", Deadline: time.Now().Add(time.Minute), Addr: "198.51.100.30", Port: 443}
	for i, h := range targets {
		g.Targets = append(g.Targets, probemsg.Target{EndpointID: int64(i + 1), Host: h, Probes: []string{"P1a", "P1b", "P1c"}})
	}
	return g
}

func result(t *testing.T, st *memStore, g probemsg.Group) probemsg.Result {
	b := st.get(probemsg.ResultKey("eu-west-2", g.CheckID, g.GroupID, g.Attempt))
	if b == nil {
		t.Fatal("no result object")
	}
	var r probemsg.Result
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestProbeGroup(t *testing.T) {
	p, st, g := newProber(t)
	g.names["b.probe.test"] = true // opted out: never connected to
	msg := group("a.probe.test", "b.probe.test", "c.probe.test")
	b, _ := json.Marshal(msg)
	if err := p.Handle(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	r := result(t, st, msg)
	if len(r.Observations) != 9 || r.DenylistSerial != 42 || r.ProbeVersion != Version {
		t.Fatalf("%d observations, serial %d", len(r.Observations), r.DenylistSerial)
	}
	okCount := 0
	for _, o := range r.Observations {
		switch {
		case o.SNI == "b.probe.test":
			if o.Outcome != tlsprobe.Denylisted {
				t.Errorf("opted-out name: %s", o.Outcome)
			}
		case o.Outcome == tlsprobe.OK:
			okCount++
			if len(o.Chain) != 1 || r.Certs[o.Chain[0]] == nil || o.Transcript == "" || st.get(o.Transcript) == nil {
				t.Errorf("observation without its certificate or transcript: %+v", o.Chain)
			}
			h := sha256.Sum256(r.Certs[o.Chain[0]])
			if hex.EncodeToString(h[:]) != o.Chain[0] {
				t.Error("certificate key is not its SHA-256")
			}
		}
	}
	wantOK := 4 // P1a and P1c for a and c
	if tlsconfig.Supported(tlsconfig.SecP384r1MLKEM1024) {
		wantOK = 6
	}
	if okCount != wantOK || len(r.Certs) != 1 {
		t.Errorf("%d handshakes completed, %d certificates", okCount, len(r.Certs))
	}
	if r.Peaks.Grants != 6 || r.Peaks.VHost > 3 {
		t.Errorf("peaks %+v", r.Peaks)
	}
	out, in, err := probemsg.DecodeTranscript(st.get(r.Observations[0].Transcript))
	if err != nil || len(out) == 0 || len(in) == 0 {
		t.Errorf("transcript: %d %d %v", len(out), len(in), err)
	}
}

func TestOptedOutAddress(t *testing.T) {
	p, st, g := newProber(t)
	g.prefix = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	msg := group("a.probe.test")
	b, _ := json.Marshal(msg)
	if err := p.Handle(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	for _, o := range result(t, st, msg).Observations {
		if o.Outcome != tlsprobe.Denylisted {
			t.Errorf("%s: %s", o.Probe, o.Outcome)
		}
	}
}

func TestDeadlineAndStaleList(t *testing.T) {
	p, st, g := newProber(t)
	late := group("a.probe.test")
	late.Deadline = time.Now().Add(-time.Second)
	b, _ := json.Marshal(late)
	if err := p.Handle(context.Background(), b); err != nil || len(st.objs) != 0 {
		t.Fatalf("late group: %v, %d objects", err, len(st.objs))
	}
	g.stale = true
	b, _ = json.Marshal(group("a.probe.test"))
	if err := p.Handle(context.Background(), b); !errors.Is(err, errAbandon) || len(st.objs) != 0 {
		t.Fatalf("stale list: %v, %d objects", err, len(st.objs))
	}
	for _, bad := range []string{`{`, `{"v":1,"kind":"probe"}`, `{"v":1,"kind":"probe","check_id":"x","group_id":1,"attempt":1,"deadline":"2030-01-01T00:00:00Z","addr":"10.0.0.1","port":22,"targets":[{"host":"a.b","probes":["P1a"]}]}`} {
		if err := p.Handle(context.Background(), []byte(bad)); err == nil || errors.Is(err, errAbandon) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// TestFetchGroup: the fetcher follows the issuer's own URL one level, stops
// at an anchor's subject, and never makes more than two fetches per endpoint.
func TestFetchGroup(t *testing.T) {
	rootKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rootT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Root"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	var mu sync.Mutex
	hits := map[string]int{}
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		tm := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "CA " + r.URL.Path}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, IssuingCertificateURL: []string{srvURL + r.URL.Path + "/up"}}
		der, _ := x509.CreateCertificate(rand.Reader, tm, rootT, &k.PublicKey, rootKey)
		_, _ = w.Write(der)
	}))
	defer srv.Close()
	srvURL = strings.Replace(srv.URL, "127.0.0.1", "ca.probe.test", 1)
	p, st, _ := newProber(t)
	p.Fetcher = &aia.Fetcher{
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		CheckName: func(string) error { return nil },
		CheckAddr: func(netip.Addr) error { return nil },
	}
	rootSubj := sha256.Sum256(func() []byte {
		der, _ := x509.CreateCertificate(rand.Reader, rootT, rootT, &rootKey.PublicKey, rootKey)
		c, _ := x509.ParseCertificate(der)
		return c.RawSubject
	}())
	for _, stop := range [][]string{nil, {hex.EncodeToString(rootSubj[:])}} {
		mu.Lock()
		hits = map[string]int{}
		mu.Unlock()
		p.Fetcher = &aia.Fetcher{Resolve: p.Fetcher.Resolve, CheckName: p.Fetcher.CheckName, CheckAddr: p.Fetcher.CheckAddr}
		msg := probemsg.Group{V: 1, Kind: probemsg.KindFetch, CheckID: "6f1c2a90-1b2c-4d3e-8f00-123456789abc", GroupID: 9, Attempt: len(stop) + 1,
			Region: "eu-west-2", Deadline: time.Now().Add(time.Minute), StopSubjects: stop,
			Fetches: []probemsg.Fetch{{EndpointID: 5, Host: "e.probe.test", URLs: []string{srvURL + "/a"}}}}
		b, _ := json.Marshal(msg)
		if err := p.Handle(context.Background(), b); err != nil {
			t.Fatal(err)
		}
		r := result(t, st, msg)
		want := 2
		if stop != nil {
			want = 1
		}
		if len(r.Fetched) != want || len(r.Certs) != want {
			t.Errorf("stop=%v: %d fetches, %d certificates, want %d (hits %v)", stop != nil, len(r.Fetched), len(r.Certs), want, hits)
		}
	}
}

type fakeQueue struct {
	mu      sync.Mutex
	msgs    []Message
	deleted []string
}

func (q *fakeQueue) Receive(ctx context.Context) ([]Message, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	m := q.msgs
	q.msgs = nil
	if len(m) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	return m, nil
}
func (q *fakeQueue) Delete(_ context.Context, r string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.deleted = append(q.deleted, r)
	return nil
}
func (q *fakeQueue) Extend(context.Context, string, time.Duration) error { return nil }

func TestRunLoop(t *testing.T) {
	p, st, _ := newProber(t)
	q := &fakeQueue{}
	p.Queue = q
	for i := 1; i <= 3; i++ {
		g := group("a.probe.test")
		g.GroupID = int64(i)
		b, _ := json.Marshal(g)
		q.msgs = append(q.msgs, Message{Body: string(b), Receipt: fmt.Sprint(i)})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { _ = p.Run(ctx) }()
	for ctx.Err() == nil {
		q.mu.Lock()
		n := len(q.deleted)
		q.mu.Unlock()
		if n == 3 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	st.mu.Lock()
	defer st.mu.Unlock()
	results := 0
	for k := range st.objs {
		if strings.HasPrefix(k, "results/groups/") {
			results++
		}
	}
	if results != 3 {
		t.Fatalf("%d result objects", results)
	}
}

// v2 is a version 2 group: R0.1's free-check probes, with P1a recorded.
func v2(targets ...string) probemsg.Group {
	g := group(targets...)
	g.V, g.ProbeSet, g.Record = probemsg.Version, probemsg.ProbeSetR01, true
	g.AfterP1 = []string{codecprobe.JobP4, codecprobe.JobDrop, codecprobe.JobDraft}
	for i := range g.Targets {
		g.Targets[i].Probes = []string{"P1a", "P1b", "P1c", codecprobe.JobP4, codecprobe.JobDrop, codecprobe.JobDraft}
	}
	return g
}

func TestVersion2Group(t *testing.T) {
	p, st, _ := newProber(t)
	g := v2("a.probe.test", "b.probe.test")
	body, _ := json.Marshal(g)
	if err := p.Handle(context.Background(), body); err != nil {
		t.Fatal(err)
	}
	r := result(t, st, g)
	if r.V != probemsg.Version || len(r.Observations) != 6 {
		t.Fatalf("v %d, %d observations", r.V, len(r.Observations))
	}
	per := map[int64]int{}
	for _, c := range r.Codec {
		per[c.EndpointID]++
		if c.Outcome != codecprobe.Answer {
			t.Errorf("%s: %s %s", c.Probe, c.Outcome, c.Error)
		}
	}
	// H1 to H4, L-C and the draft: six hellos, nine connections with P1.
	if per[1] != 6 || per[2] != 6 {
		t.Errorf("hellos per endpoint: %v", per)
	}
	// Every connection went through the limiter.
	if r.Peaks.Grants != 18 {
		t.Errorf("%d grants, want 18", r.Peaks.Grants)
	}
	recorded := 0
	for _, o := range r.Observations {
		if o.Probe != "P1a" {
			if o.RecordDigest != "" {
				t.Errorf("%s recorded", o.Probe)
			}
			continue
		}
		b := st.get(record.Key(record.KindFree, o.RecordDigest))
		rec, err := record.Decode(b, o.RecordDigest)
		if err != nil {
			t.Fatalf("record for endpoint %d: %v", o.EndpointID, err)
		}
		if _, err := record.Check(rec); err != nil {
			t.Fatalf("record does not verify: %v", err)
		}
		if rec.Target.Host != o.SNI || rec.Target.ProberVersion != Version || rec.Claim.Group != o.CurveID {
			t.Errorf("record target or claim: %+v %+v", rec.Target, rec.Claim)
		}
		recorded++
	}
	if recorded != 2 {
		t.Errorf("%d records", recorded)
	}
}

// TestAfterP1: an endpoint none of whose P1 handshakes completed gets no
// codec hellos.
func TestAfterP1(t *testing.T) {
	p, st, _ := newProber(t)
	g := v2("a.probe.test")
	g.Targets[0].Probes = []string{"P1b", codecprobe.JobP4} // P1b fails on toolchains without SecP384r1MLKEM1024
	if tlsconfig.Supported(tlsconfig.SecP384r1MLKEM1024) {
		t.Skip("P1b completes on this toolchain")
	}
	body, _ := json.Marshal(g)
	if err := p.Handle(context.Background(), body); err != nil {
		t.Fatal(err)
	}
	if r := result(t, st, g); len(r.Codec) != 0 {
		t.Errorf("%d hellos sent after P1 failed", len(r.Codec))
	}
}

func TestShadowAndVersions(t *testing.T) {
	p, st, _ := newProber(t)
	g := v2("a.probe.test")
	g.Shadow, g.Record = true, false
	body, _ := json.Marshal(g)
	if err := p.Handle(context.Background(), body); err != nil {
		t.Fatal(err)
	}
	if st.get(probemsg.ResultKey("eu-west-2", g.CheckID, g.GroupID, g.Attempt)) != nil {
		t.Error("a shadow result went to results/")
	}
	if len(st.keys("results-shadow/groups/")) != 1 || len(st.keys("results-shadow/transcripts/")) == 0 || len(st.keys("results/")) != 0 {
		t.Errorf("shadow keys: %v", st.keys(""))
	}
	// A version 1 group still runs, and gets a version 1 result.
	g1 := group("a.probe.test")
	g1.GroupID = 8
	body, _ = json.Marshal(g1)
	if err := p.Handle(context.Background(), body); err != nil {
		t.Fatal(err)
	}
	if r := result(t, st, g1); r.V != 1 || len(r.Codec) != 0 {
		t.Errorf("v1 result: v %d, %d hellos", r.V, len(r.Codec))
	}
	// Version 1 may not name codec probes; no version may name unknown ones.
	bad := group("a.probe.test")
	bad.Targets[0].Probes = []string{"P1a", codecprobe.JobP4}
	if bad.Validate() == nil {
		t.Error("a version 1 group named P4")
	}
	bad = v2("a.probe.test")
	bad.Targets[0].Probes = []string{"P1a", "P9"}
	if bad.Validate() == nil {
		t.Error("an unknown probe was accepted")
	}
}
