package freecheck

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/discovery/dnsq"
	"github.com/paymanprime/rating_pqc/discovery/normalise"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/lab"
	"github.com/paymanprime/rating_pqc/pki/ccadb"
	"github.com/paymanprime/rating_pqc/pki/cdnranges"
	"github.com/paymanprime/rating_pqc/pki/ctsearch"
	"github.com/paymanprime/rating_pqc/pki/keyclass"
	"github.com/paymanprime/rating_pqc/pki/rootstore"
	"github.com/paymanprime/rating_pqc/probe/aia"
	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/denylist"
	"github.com/paymanprime/rating_pqc/probe/guard"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/probe/prober"
	"github.com/paymanprime/rating_pqc/probe/ratelimit"
	"github.com/paymanprime/rating_pqc/probe/record"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
	"github.com/paymanprime/rating_pqc/refdata"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

// ---------------------------------------------------------------- fakes

type memObjects struct {
	mu   sync.Mutex
	objs map[string][]byte
}

func (m *memObjects) Get(_ context.Context, k string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.objs[k]
	if !ok {
		return nil, awsapi.ErrNotFound
	}
	return b, nil
}
func (m *memObjects) Put(_ context.Context, k, _ string, b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.objs == nil {
		m.objs = map[string][]byte{}
	}
	m.objs[k] = append([]byte(nil), b...)
	return nil
}
func (m *memObjects) PutRecord(ctx context.Context, k string, b []byte) error {
	if _, err := m.Get(ctx, k); err == nil {
		return nil // written once
	}
	return m.Put(ctx, k, "application/json", b)
}
func (m *memObjects) Delete(_ context.Context, k string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.objs, k)
	return nil
}
func (m *memObjects) count(prefix string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k := range m.objs {
		if strings.HasPrefix(k, prefix) {
			n++
		}
	}
	return n
}

type sent struct {
	region string
	g      probemsg.Group
}

type memSender struct {
	mu   sync.Mutex
	msgs []sent
}

func (s *memSender) Send(_ context.Context, region string, g probemsg.Group) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.msgs = append(s.msgs, sent{region, g})
	return nil
}
func (s *memSender) take() []sent {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.msgs
	s.msgs = nil
	return m
}

type mail struct {
	to string
	e  report.Email
}

type memMail struct {
	mu   sync.Mutex
	sent []mail
}

func (m *memMail) Send(_ context.Context, to string, e report.Email, _ map[string]string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, mail{to, e})
	return fmt.Sprintf("msg-%d", len(m.sent)), nil
}

type fakeRef struct {
	labAnchors []*x509.Certificate
	ccadb      []ccadb.Entry
}

func (f *fakeRef) RootStore(context.Context) (*rootstore.Snapshot, *refdata.LastGood, error) {
	return &rootstore.Snapshot{Commit: "0123456789abcdef0123456789abcdef01234567"},
		&refdata.LastGood{RawSHA256: strings.Repeat("ab", 32), UpstreamID: "0123456789abcdef0123456789abcdef01234567", FetchedAt: time.Now()}, nil
}
func (f *fakeRef) CCADB(context.Context) ([]ccadb.Entry, error)            { return f.ccadb, nil }
func (f *fakeRef) CDN(context.Context) (cdnranges.Set, error)              { return cdnranges.Set{}, nil }
func (f *fakeRef) LabAnchors(context.Context) ([]*x509.Certificate, error) { return f.labAnchors, nil }

type ctReplay struct{ iss []ctsearch.Issuance }

func (c ctReplay) Domain(context.Context, string) (ctsearch.Result, error) {
	return ctsearch.Result{Issuances: c.iss, Pages: 1}, nil
}
func (c ctReplay) Host(_ context.Context, h string) (ctsearch.Result, error) {
	var out []ctsearch.Issuance
	for _, is := range c.iss {
		for _, n := range is.DNSNames {
			if n == h {
				out = append(out, is)
			}
		}
	}
	return ctsearch.Result{Issuances: out, Pages: 1}, nil
}

type dnsMap map[string][]string

func (m dnsMap) Lookup(_ context.Context, n string) (dnsq.Answer, error) {
	a := dnsq.Answer{Name: n}
	addrs, ok := m[n]
	if !ok {
		addrs, ok = m["*"]
	}
	if !ok {
		a.NX = true
		return a, nil
	}
	for _, s := range addrs {
		a.V4 = append(a.V4, netip.MustParseAddr(s))
	}
	return a, nil
}

type allow struct{ names map[string]bool }

func (a allow) CheckName(n string) error {
	if a.names[n] {
		return errors.New("opted out")
	}
	return nil
}
func (allow) CheckAddr(x netip.Addr) error { return guard.Check(x) }

type probeGuard struct{}

func (probeGuard) MayProbe(time.Time) bool               { return true }
func (probeGuard) CheckName(string, time.Time) error     { return nil }
func (probeGuard) CheckAddr(netip.Addr, time.Time) error { return nil }
func (probeGuard) Status(time.Time) denylist.Status      { return denylist.Status{Serial: 1} }

// ---------------------------------------------------------------- harness

type harness struct {
	t       *testing.T
	d       *Deps
	q       *jobq.Queue
	sender  *memSender
	results *memObjects
	reports *memObjects
	mail    *memMail
	probers map[string]*prober.Prober
	clock   time.Duration
	pki     *lab.PKI
}

const (
	labAddr  = "45.33.10.10" // every lab name
	downAddr = "45.33.10.12" // a closed port
)

func newHarness(t *testing.T) *harness {
	// The free check runs as pqr_app in production (Stage 3), so it does here.
	db, _ := storetest.Roles(t, storetest.New(t))
	aiaLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, aiaPort, _ := net.SplitHostPort(aiaLn.Addr().String())
	p, err := lab.New("lab.test", "http://aia.lab.test:"+aiaPort, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.ServeAIA(aiaLn) }()
	tlsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.ServeTLS(tlsLn) }()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedAddr := closed.Addr().String()
	closed.Close()
	t.Cleanup(func() { aiaLn.Close(); tlsLn.Close() })

	// Certificate search knows every lab name, with its real issuer.
	var iss []ctsearch.Issuance
	var owners []ccadb.Entry
	for i, c := range p.Cases {
		var issuer *x509.Certificate
		if len(c.Chain) > 1 {
			issuer = c.Chain[1]
		} else {
			issuer, _ = x509.ParseCertificate(p.Files["l9-issuing.der"])
		}
		spki := keyclass.SPKISHA256(issuer)
		iss = append(iss, ctsearch.Issuance{ID: fmt.Sprint(i), DNSNames: []string{c.Host}, NotBefore: c.Chain[0].NotBefore, NotAfter: c.Chain[0].NotAfter,
			Issuer: ctsearch.Issuer{PubkeySHA256: hex.EncodeToString(spki[:]), KeyClass: keyclass.OfCert(issuer)}})
		h := sha256.Sum256(issuer.Raw)
		owners = append(owners, ccadb.Entry{CertSHA256: hex.EncodeToString(h[:]), SPKISHA256: hex.EncodeToString(spki[:]), Owner: "PQR Lab CA"})
	}
	h := &harness{t: t, sender: &memSender{}, results: &memObjects{}, reports: &memObjects{}, mail: &memMail{}, pki: p}
	typst := os.Getenv("PQR_TYPST")
	if typst == "" {
		typst, _ = exec.LookPath("typst")
	}
	h.d = &Deps{DB: db, CT: ctReplay{iss}, CTLimits: ctsearch.Plans["large"], Guard: allow{names: map[string]bool{"optout.lab.test": true}},
		DNS:    dnsMap{"*": {labAddr}, "l5.lab.test": {labAddr, "45.33.10.11"}, "down.lab.test": {downAddr}, "gone.lab.test": nil},
		Ref:    &fakeRef{labAnchors: p.Anchors, ccadb: owners},
		Probes: h.sender, Regions: []string{"us-east-1", "eu-west-2"}, Results: h.results, Reports: h.reports, Mail: h.mail,
		PDF: report.PDFRenderer{Typst: typst}, PDFOptional: typst == "", TokenKey: []byte("test key, 32 bytes long........."),
		BaseURL: "https://pqr.example", Rule: classify.ChromeP256, Now: func() time.Time { return time.Now().Add(h.clock) }}
	delete(h.d.DNS.(dnsMap), "gone.lab.test")
	h.q = &jobq.Queue{DB: db, Worker: "test"}
	h.d.Register(h.q)
	dialer := &net.Dialer{}
	redirect := func(ctx context.Context, n, address string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(address)
		if host == downAddr {
			return dialer.DialContext(ctx, n, closedAddr)
		}
		return dialer.DialContext(ctx, n, tlsLn.Addr().String())
	}
	h.probers = map[string]*prober.Prober{}
	for i, region := range h.d.Regions {
		h.probers[region] = &prober.Prober{Region: region, ProbeHost: "i-" + region, SourceAddr: fmt.Sprintf("203.0.113.%d", 10+i), Store: h.results, Guard: probeGuard{},
			Limiter: ratelimit.New(ratelimit.Limits{PerVHost: 5 * time.Millisecond, PerAddr: time.Millisecond, PerCDNAddr: time.Millisecond, InFlight: 32}),
			TLS:     &tlsprobe.Prober{Dial: redirect, ConnectTimeout: time.Second, HandshakeTimeout: 2 * time.Second},
			Codec:   &codecprobe.Runner{Dial: redirect, ConnectTimeout: time.Second, AnswerTimeout: 2 * time.Second},
			Fetcher: &aia.Fetcher{Resolve: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			},
				CheckName: func(string) error { return nil }, CheckAddr: func(netip.Addr) error { return nil }}}
	}
	if err := SetFlag(context.Background(), db, FlagLab, true, "test", "lab checks in the end-to-end test"); err != nil {
		t.Fatal(err)
	}
	return h
}

// drain runs ready jobs; if probe is set, it also hands sent groups to the
// probe hosts of their regions and enqueues the results, as S3 events would.
func (h *harness) drain(probe bool) {
	ctx := context.Background()
	for i := 0; i < 500; i++ {
		ran, err := h.q.RunOne(ctx)
		if err != nil {
			h.t.Fatal(err)
		}
		if ran {
			continue
		}
		msgs := h.sender.take()
		if len(msgs) == 0 || !probe {
			return
		}
		for _, m := range msgs {
			b, _ := json.Marshal(m.g)
			if err := h.probers[m.region].Handle(ctx, b); err != nil {
				h.t.Fatalf("probe host: %v", err)
			}
			if err := h.d.EnqueueIngest(ctx, probemsg.ResultKey(m.region, m.g.CheckID, m.g.GroupID, m.g.Attempt)); err != nil {
				h.t.Fatal(err)
			}
		}
	}
	h.t.Fatal("jobs did not settle")
}

func (h *harness) state(id string) string {
	var s string
	if err := h.d.DB.QueryRow(`SELECT state FROM free_check WHERE id = $1`, id).Scan(&s); err != nil {
		h.t.Fatal(err)
	}
	return s
}

func (h *harness) create(email string, lab bool, lines ...string) Created {
	var ls []normalise.Line
	for i, l := range lines {
		kind := normalise.Domain
		if strings.Count(l, ".") > 1 {
			kind = normalise.Host
		}
		ls = append(ls, normalise.Line{No: i + 1, Raw: l, Name: l, Kind: kind, Port: 443})
	}
	ls = append(ls, normalise.Line{No: len(lines) + 1, Raw: "127.0.0.1", Kind: normalise.Rejected, Reason: "IP addresses are not accepted"})
	c, err := h.d.Create(context.Background(), NewCheck{Email: email, EmailDomain: strings.Split(email, "@")[1], Source: netip.MustParseAddr("198.51.100.77"), Lines: ls, Lab: lab},
		func(c Created) error {
			_, err := h.d.Mail.Send(context.Background(), email, report.VerificationEmail(h.d.BaseURL, c.VerifyToken, len(lines)), nil)
			return err
		})
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

var tokenRE = regexp.MustCompile(`/r/([A-Za-z0-9_-]{43})`)

// ---------------------------------------------------------------- tests

// TestEndToEnd runs a lab check from submission to purge: no job before the
// button press (T-02), discovery with replayed certificate search (T-03),
// real handshakes with one retry from the other region, an issuer fetch
// (L9), the lab matrix through the whole pipeline (T-06), the report and its
// manifest (T-10), and deletion after 30 days (T-11).
func TestEndToEnd(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	c := h.create("buyer@bank.example", true, "lab.test", "l7.lab.test", "l8.lab.test", "down.lab.test", "optout.lab.test", "gone.lab.test")

	var jobs int
	h.d.DB.QueryRow(`SELECT count(*) FROM job`).Scan(&jobs)
	if jobs != 0 || h.state(c.ID) != StateSubmitted {
		t.Fatalf("%d jobs before verification", jobs)
	}
	if _, err := h.d.Verify(ctx, "not-a-token"); !errors.Is(err, ErrBadToken) {
		t.Fatalf("bad token: %v", err)
	}
	status, err := h.d.Verify(ctx, c.VerifyToken)
	if err != nil || status != c.StatusToken {
		t.Fatalf("verify: %v", err)
	}
	if _, err := h.d.Verify(ctx, c.VerifyToken); !errors.Is(err, ErrUsed) {
		t.Fatalf("reuse: %v", err)
	}

	h.drain(true)
	if s := h.state(c.ID); s != StateDelivered {
		var reason sql.NullString
		h.d.DB.QueryRow(`SELECT failed_reason FROM free_check WHERE id = $1`, c.ID).Scan(&reason)
		t.Fatalf("state %s (%s)", s, reason.String)
	}

	// Every lab case got its class and findings through the pipeline.
	for _, lc := range h.pki.Cases {
		var class sql.NullString
		var status string
		if err := h.d.DB.QueryRow(`SELECT class, status FROM endpoint WHERE check_id = $1 AND host = $2`, c.ID, lc.Host).Scan(&class, &status); err != nil {
			t.Fatalf("%s: %v", lc.ID, err)
		}
		var codes []string
		rows, _ := h.d.DB.Query(`SELECT code FROM finding f JOIN endpoint e ON e.id = f.endpoint_id WHERE e.check_id = $1 AND e.host = $2`, c.ID, lc.Host)
		for rows.Next() {
			var code string
			rows.Scan(&code)
			codes = append(codes, code)
		}
		rows.Close()
		if status != classify.StatusMeasured || !class.Valid {
			t.Errorf("%s: status %s", lc.ID, status)
			continue
		}
		if err := lc.Check(classify.Class(class.String[0]), codes); err != nil {
			t.Error(err)
		}
	}
	// The closed port: refused in one region, retried in the other, not measured.
	var nm string
	var attempts int
	h.d.DB.QueryRow(`SELECT COALESCE(not_measured_reason, ''), (SELECT count(DISTINCT region) FROM observation WHERE endpoint_id = e.id)
		FROM endpoint e WHERE check_id = $1 AND host = 'down.lab.test'`, c.ID).Scan(&nm, &attempts)
	if nm != "refused" || attempts != 2 {
		t.Errorf("down.lab.test: reason %q, %d regions", nm, attempts)
	}
	h.d.DB.QueryRow(`SELECT COALESCE(not_measured_reason, '') FROM endpoint WHERE check_id = $1 AND host = 'optout.lab.test'`, c.ID).Scan(&nm)
	if nm != "opted out" {
		t.Errorf("optout.lab.test: %q", nm)
	}

	// The report: five files whose hashes match the manifest; one email with
	// a working link and no supplier names.
	if n := h.reports.count("reports/" + c.ID + "/"); n < 4 {
		t.Fatalf("%d report files", n)
	}
	var manifest map[string]string
	mb, _ := h.reports.Get(ctx, ReportKey(c.ID, report.NameManifest))
	json.Unmarshal(mb, &manifest)
	for name, want := range manifest {
		b, _ := h.reports.Get(ctx, ReportKey(c.ID, name))
		if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != want {
			t.Errorf("%s does not match the manifest", name)
		}
	}
	html, _ := h.reports.Get(ctx, ReportKey(c.ID, report.NameHTML))
	for _, want := range []string{"l1.lab.test", "PQR Lab CA", "fetched from an issuer URL", "Lines not checked"} {
		if !strings.Contains(string(html), want) {
			t.Errorf("report page lacks %q", want)
		}
	}
	last := h.mail.sent[len(h.mail.sent)-1]
	m := tokenRE.FindStringSubmatch(last.e.Text)
	if len(h.mail.sent) != 2 || m == nil || strings.Contains(last.e.Text, "lab.test") {
		t.Fatalf("report email: %d sent, %q", len(h.mail.sent), last.e.Text)
	}
	if id, err := h.d.ReportByToken(ctx, m[1]); err != nil || id != c.ID {
		t.Fatalf("report link: %v", err)
	}
	// A rerun (after a classifier fix) delivers a corrected report under the
	// same link.
	if err := h.d.Rerun(ctx, c.ID, true); err != nil {
		t.Fatal(err)
	}
	h.drain(true)
	if s := h.state(c.ID); s != StateDelivered || len(h.mail.sent) != 3 || !strings.Contains(h.mail.sent[2].e.Text, m[1]) {
		t.Fatalf("rerun: state %s, %d emails", s, len(h.mail.sent))
	}
	h.clock = 8 * 24 * time.Hour
	if _, err := h.d.ReportByToken(ctx, m[1]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("report link after 8 days: %v", err)
	}

	// Day 31: everything about the check is gone; certificates stay, unlinked.
	h.clock = 0
	h.d.DB.Exec(`UPDATE free_check SET created_at = now() - interval '31 days' WHERE id = $1`, c.ID)
	if err := h.d.SchedulePurge(ctx); err != nil {
		t.Fatal(err)
	}
	h.drain(false)
	var left, certs int
	h.d.DB.QueryRow(`SELECT (SELECT count(*) FROM free_check) + (SELECT count(*) FROM endpoint) + (SELECT count(*) FROM observation) + (SELECT count(*) FROM check_line)`).Scan(&left)
	h.d.DB.QueryRow(`SELECT count(*) FROM cert`).Scan(&certs)
	if left != 0 || h.reports.count("reports/") != 0 || h.results.count("results/") != 0 || certs == 0 {
		t.Fatalf("after purge: %d rows, %d report objects, %d result objects, %d certificates", left, h.reports.count("reports/"), h.results.count("results/"), certs)
	}
}

// TestDeadline: groups that never report are given up at the deadline and the
// check is delivered with those endpoints not measured.
func TestDeadline(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	c := h.create("ops@bank.example", true, "l5.lab.test")
	if _, err := h.d.Verify(ctx, c.VerifyToken); err != nil {
		t.Fatal(err)
	}
	h.drain(false) // groups are sent and never answered
	if s := h.state(c.ID); s != StateProbing {
		t.Fatalf("state %s", s)
	}
	h.clock = ProbeDeadline + time.Minute
	if err := h.d.ScheduleWatchdog(ctx); err != nil {
		t.Fatal(err)
	}
	h.drain(false)
	var reason string
	h.d.DB.QueryRow(`SELECT COALESCE(not_measured_reason, '') FROM endpoint WHERE check_id = $1`, c.ID).Scan(&reason)
	if s := h.state(c.ID); s != StateDelivered || reason != "no probe result" {
		t.Fatalf("state %s, reason %q", s, reason)
	}
}

// TestQuotas is part of T-15: each quota refuses, inside the transaction.
func TestQuotas(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	mk := func(email string, ip string) error {
		ls := []normalise.Line{{No: 1, Raw: "a.com", Name: "a.com", Kind: normalise.Domain}}
		_, err := h.d.Create(ctx, NewCheck{Email: email, EmailDomain: strings.Split(email, "@")[1], Source: netip.MustParseAddr(ip), Lines: ls},
			func(Created) error { return nil })
		return err
	}
	verifyAll := func() { h.d.DB.Exec(`UPDATE free_check SET state = 'verified' WHERE state = 'submitted'`) }
	if err := mk("a@x.example", "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	var qe *QuotaError
	if err := mk("a@x.example", "198.51.100.1"); !errors.As(err, &qe) || qe.Scope != "pending" {
		t.Fatalf("second unverified: %v", err)
	}
	for i := 0; i < 2; i++ {
		verifyAll()
		if err := mk("a@x.example", "198.51.100.1"); err != nil {
			t.Fatal(err)
		}
	}
	verifyAll()
	if err := mk("a@x.example", "198.51.100.1"); !errors.As(err, &qe) || qe.Scope != "email" {
		t.Fatalf("fourth for the address: %v", err)
	}
	// The source /24 has used 3 of 10; 7 more from other addresses in it.
	for i := 0; i < 7; i++ {
		verifyAll()
		if err := mk(fmt.Sprintf("u%d@y%d.example", i, i), "198.51.100.200"); err != nil {
			t.Fatal(err)
		}
	}
	verifyAll()
	if err := mk("z@z.example", "198.51.100.9"); !errors.As(err, &qe) || qe.Scope != "source_net" {
		t.Fatalf("eleventh from the /24: %v", err)
	}
	// A refused submission used no quota.
	var n int
	h.d.DB.QueryRow(`SELECT count FROM quota WHERE scope = 'email_domain' AND key = 'z.example'`).Scan(&n)
	if n != 0 {
		t.Fatalf("refused submission took quota: %d", n)
	}
	if got := SourceNet(netip.MustParseAddr("2001:db8:1:2:3::1")).String(); got != "2001:db8:1::/48" {
		t.Errorf("IPv6 source net %s", got)
	}
}

// TestCanary: the hourly canary creates a lab check, and the next hour judges
// it against the lab matrix.
func TestCanary(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.d.Canary = &Canary{Email: "canary@pqr.example", LabDomain: "lab.test"}
	if err := h.d.ScheduleCanary(ctx); err != nil {
		t.Fatal(err)
	}
	h.drain(true)
	var id string
	h.d.DB.QueryRow(`SELECT check_id FROM canary_run`).Scan(&id)
	if id == "" || h.state(id) != StateDelivered {
		t.Fatalf("canary check %q not delivered", id)
	}
	h.clock = time.Hour
	if err := h.d.ScheduleCanary(ctx); err != nil {
		t.Fatal(err)
	}
	h.drain(false)
	var passed sql.NullBool
	var detail sql.NullString
	h.d.DB.QueryRow(`SELECT passed, detail FROM canary_run WHERE check_id = $1`, id).Scan(&passed, &detail)
	if !passed.Valid || !passed.Bool {
		t.Fatalf("canary judged %v: %s", passed, detail.String)
	}
	var runs int
	h.d.DB.QueryRow(`SELECT count(*) FROM canary_run`).Scan(&runs)
	if runs != 2 {
		t.Fatalf("%d canary runs", runs)
	}
}

// TestCanaryDropTest: Monday's 04:00 canary runs R0.1 with the flag off, and
// the judge holds the drop findings to lab.DropTest (U-07's weekly half).
func TestCanaryDropTest(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.d.Canary = &Canary{Email: "canary@pqr.example", LabDomain: "lab.test"}
	now := time.Now().UTC()
	monday := time.Date(now.Year(), now.Month(), now.Day(), 4, 0, 0, 0, time.UTC)
	for monday.Weekday() != time.Monday || monday.Before(now) {
		monday = monday.AddDate(0, 0, 1)
	}
	if !DropTestHour(monday) || DropTestHour(monday.Add(time.Hour)) || DropTestHour(monday.AddDate(0, 0, 1)) {
		t.Fatal("DropTestHour")
	}
	h.d.Now = func() time.Time { return monday.Add(h.clock) }
	if err := h.d.ScheduleCanary(ctx); err != nil {
		t.Fatal(err)
	}
	h.drain(true)
	var id, ps string
	h.d.DB.QueryRow(`SELECT r.check_id, c.probe_set FROM canary_run r JOIN free_check c ON c.id = r.check_id`).Scan(&id, &ps)
	if ps != probemsg.ProbeSetR01 || h.state(id) != StateDelivered {
		t.Fatalf("canary check %q probe set %q state %s", id, ps, h.state(id))
	}
	if on, _ := BoolFlag(ctx, h.d.DB, FlagProbeSetR01); on {
		t.Fatal("the flag must stay off")
	}
	h.clock = time.Hour
	if err := h.d.ScheduleCanary(ctx); err != nil {
		t.Fatal(err)
	}
	h.drain(false)
	var passed sql.NullBool
	var detail sql.NullString
	h.d.DB.QueryRow(`SELECT passed, detail FROM canary_run WHERE check_id = $1`, id).Scan(&passed, &detail)
	if !passed.Valid || !passed.Bool {
		t.Fatalf("drop-test canary judged %v: %s", passed, detail.String)
	}
	// The next hour's canary is back on R0, as the flag says.
	h.d.DB.QueryRow(`SELECT c.probe_set FROM canary_run r JOIN free_check c ON c.id = r.check_id WHERE r.check_id <> $1`, id).Scan(&ps)
	if ps != "" && ps != probemsg.ProbeSetR0 {
		t.Fatalf("next canary probe set %q", ps)
	}
	// A wrong drop finding fails the judge.
	if _, err := h.d.DB.Exec(`DELETE FROM finding WHERE code = 'SPLIT'`); err != nil {
		t.Fatal(err)
	}
	err := storeTx(ctx, h.d.DB, func(tx *sql.Tx) error {
		ok, _, detail, err := h.d.judgeCanary(ctx, tx, id, StateDelivered)
		if ok || !strings.Contains(detail, "drop test") {
			t.Errorf("judge without SPLIT: %v %q", ok, detail)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestLabCheckProbeSet: the load test's lab checks run R0.1 with the flag
// off; a requester's check cannot name a probe set.
func TestLabCheckProbeSet(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id, err := h.d.CreateLabCheckWith(ctx, "ops@pqr.example", []string{"l10.lab.test"}, probemsg.ProbeSetR01)
	if err != nil {
		t.Fatal(err)
	}
	h.drain(true)
	var ps string
	var codec int
	h.d.DB.QueryRow(`SELECT probe_set FROM free_check WHERE id = $1`, id).Scan(&ps)
	h.d.DB.QueryRow(`SELECT count(*) FROM codec_observation o JOIN endpoint e ON e.id = o.endpoint_id WHERE e.check_id = $1`, id).Scan(&codec)
	if ps != probemsg.ProbeSetR01 || codec == 0 || h.state(id) != StateDelivered {
		t.Fatalf("probe set %q, %d codec hellos, state %s", ps, codec, h.state(id))
	}
	if on, _ := BoolFlag(ctx, h.d.DB, FlagProbeSetR01); on {
		t.Fatal("the flag must stay off")
	}
	_, err = h.d.Create(ctx, NewCheck{Email: "a@bank.example", EmailDomain: "bank.example", Source: netip.MustParseAddr("192.0.2.1"),
		Lines: []normalise.Line{{No: 1, Raw: "l10.lab.test", Name: "l10.lab.test", Kind: normalise.Host, Port: 443}}, ProbeSet: probemsg.ProbeSetR01},
		func(Created) error { return nil })
	if err == nil {
		t.Fatal("a requester's check named a probe set")
	}
}

// TestEndToEndR01 runs a lab check with the probe_set_r01 flag on (U-07 and
// U-10 in process): version 2 groups, P4 and the drop and draft tests after
// P1, the drop test confirmed from the second region, records written and
// checked, at most 9 connections per endpoint and 18 with retries, and the
// probe set fixed for the check when the flag is turned off midway.
func TestEndToEndR01(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := SetFlag(ctx, h.d.DB, FlagProbeSetR01, true, "test", "R0.1 in the end-to-end test"); err != nil {
		t.Fatal(err)
	}
	c := h.create("buyer@bank.example", true, "l10.lab.test", "l11.lab.test", "l16.lab.test", "l17.lab.test")
	if _, err := h.d.Verify(ctx, c.VerifyToken); err != nil {
		t.Fatal(err)
	}
	// Plan the probes, then turn the flag off: the check keeps R0.1.
	for i := 0; i < 20; i++ {
		if ran, err := h.q.RunOne(ctx); err != nil || !ran {
			break
		}
	}
	if err := SetFlag(ctx, h.d.DB, FlagProbeSetR01, false, "test", "roll-back midway"); err != nil {
		t.Fatal(err)
	}
	h.drain(true)
	if s := h.state(c.ID); s != StateDelivered {
		t.Fatalf("state %s", s)
	}
	var ps string
	h.d.DB.QueryRow(`SELECT probe_set FROM free_check WHERE id = $1`, c.ID).Scan(&ps)
	if ps != probemsg.ProbeSetR01 {
		t.Fatalf("probe set %q", ps)
	}
	for _, k := range []struct {
		host, p4, drop string
		has, not       []string
	}{
		{"l10.lab.test", "retries-for-hybrid", "none", []string{"HYB", "POL"}, []string{"SPLIT", "PQLOST", "DRAFT"}},
		{"l11.lab.test", "no-hybrid", "none", []string{"CLS", "POL"}, []string{"SPLIT", "PQLOST"}},
		{"l16.lab.test", "inconclusive", "split", []string{"PQF", "SPLIT"}, []string{"PQLOST", "POL"}},
		{"l17.lab.test", "inconclusive", "pq_lost", []string{"PQF", "PQLOST"}, []string{"SPLIT", "POL"}},
	} {
		var p4, drop sql.NullString
		var id int64
		if err := h.d.DB.QueryRow(`SELECT id, p4_class, drop_finding FROM endpoint WHERE check_id = $1 AND host = $2`, c.ID, k.host).Scan(&id, &p4, &drop); err != nil {
			t.Fatal(err)
		}
		codes := map[string]map[string]any{}
		rows, _ := h.d.DB.Query(`SELECT code, detail FROM finding WHERE endpoint_id = $1`, id)
		for rows.Next() {
			var code string
			var detail []byte
			rows.Scan(&code, &detail)
			var d map[string]any
			json.Unmarshal(detail, &d)
			codes[code] = d
		}
		rows.Close()
		if p4.String != k.p4 || drop.String != k.drop {
			t.Errorf("%s: P4 %q drop %q, want %q %q", k.host, p4.String, drop.String, k.p4, k.drop)
		}
		for _, w := range k.has {
			if _, ok := codes[w]; !ok {
				t.Errorf("%s: %s missing from %v", k.host, w, codes)
			}
		}
		for _, n := range k.not {
			if _, ok := codes[n]; ok {
				t.Errorf("%s: %s present", k.host, n)
			}
		}
		if k.drop == "split" && codes["PQF"]["cause"] != "SPLIT" {
			t.Errorf("%s: PQF cause %v", k.host, codes["PQF"])
		}
		// Connections per endpoint: P1 and codec hellos, all attempts.
		var p1n, codecn, first int
		h.d.DB.QueryRow(`SELECT (SELECT count(*) FROM observation WHERE endpoint_id = $1), (SELECT count(*) FROM codec_observation WHERE endpoint_id = $1),
			(SELECT count(*) FROM observation WHERE endpoint_id = $1 AND attempt = 1) + (SELECT count(*) FROM codec_observation WHERE endpoint_id = $1 AND attempt = 1)`, id).Scan(&p1n, &codecn, &first)
		if first > 9 || p1n+codecn > 18 {
			t.Errorf("%s: %d connections first, %d in all", k.host, first, p1n+codecn)
		}
		t.Logf("%-13s P4 %-19s drop %-8s findings %v; %d connections (%d first)", k.host, p4.String, drop.String, findingCodes(codes), p1n+codecn, first)
	}
	// The same budget, as the load test (U-10) counts it, over the whole check.
	conns, err := CountConnections(context.Background(), h.d.DB, []string{c.ID})
	if err != nil || !conns.Within() || conns.Endpoints != 4 || conns.MaxAttempt != MaxConnectionsPerAttempt {
		t.Errorf("CountConnections = %+v, %v", conns, err)
	}
	// Every group was version 2 and every record verified.
	var v1 int
	h.d.DB.QueryRow(`SELECT count(*) FROM probe_group WHERE check_id = $1 AND kind = 'probe' AND NOT (message ? 'v')`, c.ID).Scan(&v1)
	if v1 != 0 {
		t.Errorf("%d version 1 probe groups in an R0.1 check", v1)
	}
	var records, verified int
	h.d.DB.QueryRow(`SELECT count(*), count(*) FILTER (WHERE outcome = 'verified') FROM record_check WHERE check_id = $1`, c.ID).Scan(&records, &verified)
	if records == 0 || verified != records {
		t.Errorf("%d records, %d verified", records, verified)
	}
	if n := h.results.count("records/free/"); n != records {
		t.Errorf("%d record objects for %d records", n, records)
	}
	// A record whose bytes changed after it was written fails the checker and
	// raises the metric the record-check-failed alarm watches.
	var digest string
	h.d.DB.QueryRow(`SELECT digest FROM record_check WHERE check_id = $1 ORDER BY digest LIMIT 1`, c.ID).Scan(&digest)
	key := record.Key(record.KindFree, digest)
	b, err := h.results.Get(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	tampered := []byte(strings.Replace(string(b), `"to_client":"`, `"to_client":"AAAA`, 1))
	if string(tampered) == string(b) {
		t.Fatalf("record %s has no to_client field", key)
	}
	_ = h.results.Put(ctx, key, "", tampered)
	var failedMetric float64
	h.d.Metrics = func(_ context.Context, name string, v float64) {
		if name == "RecordCheckFailed" {
			failedMetric += v
		}
	}
	if _, err := h.d.DB.Exec(`UPDATE record_check SET checked_at = NULL, outcome = NULL WHERE digest = $1`, digest); err != nil {
		t.Fatal(err)
	}
	if _, err := jobq.Insert(ctx, h.d.DB, KindCheckRecord, digest+"-again", recordArgs{Digest: digest}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	h.drain(false)
	var outcome, detail string
	h.d.DB.QueryRow(`SELECT outcome, detail FROM record_check WHERE digest = $1`, digest).Scan(&outcome, &detail)
	if outcome != RecordFailed || failedMetric != 1 {
		t.Errorf("tampered record: outcome %q (%s), metric %v", outcome, detail, failedMetric)
	}
	h.d.Metrics = nil
	// A new check after the roll-back runs Stage 1's probes, in version 1 groups.
	c2 := h.create("ops@bank.example", true, "l10.lab.test")
	if _, err := h.d.Verify(ctx, c2.VerifyToken); err != nil {
		t.Fatal(err)
	}
	h.drain(true)
	var codec2 int
	h.d.DB.QueryRow(`SELECT count(*) FROM codec_observation o JOIN endpoint e ON e.id = o.endpoint_id WHERE e.check_id = $1`, c2.ID).Scan(&codec2)
	h.d.DB.QueryRow(`SELECT probe_set FROM free_check WHERE id = $1`, c2.ID).Scan(&ps)
	if codec2 != 0 || ps != probemsg.ProbeSetR0 {
		t.Errorf("after roll-back: %d codec hellos, probe set %q", codec2, ps)
	}
}

func findingCodes(m map[string]map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
