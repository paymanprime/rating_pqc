package monitor

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/monitor/sched"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

type monEnv struct {
	su, app *sql.DB
	day     time.Time
	targets map[string]int64 // "host/protocol"
}

func setupMonitor(t *testing.T) *monEnv {
	t.Helper()
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	x(`INSERT INTO pqr.tenant (id, name) VALUES ('00000000-0000-4000-8000-00000000000a', 'Alpha'), ('00000000-0000-4000-8000-00000000000b', 'Beta')`)
	x(`INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) VALUES ('00000000-0000-4000-8000-00000000000a', 'monitoring', true, 't'),
		('00000000-0000-4000-8000-00000000000b', 'monitoring', false, 't')`)
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ('00000000-0000-4000-8000-0000000000c1', 'Payroll', 'payroll-co.com'),
		('00000000-0000-4000-8000-0000000000c2', 'Ledger', 'ledger-ltd.co.uk')`)
	// Ledger is on Beta's list only, and Beta's monitoring is off.
	x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000c1', 1),
		('00000000-0000-4000-8000-00000000000b', '00000000-0000-4000-8000-0000000000c2', 1)`)
	for _, e := range []struct {
		host  string
		port  int
		proto string
		role  string
		sup   string
	}{
		{"api.payroll-co.com", 443, "tls", "data", "s1"}, {"login.payroll-co.com", 443, "tls", "auth", "s1"},
		{"sftp.payroll-co.com", 22, "ssh", "data", "s1"}, {"mx1.payroll-co.com", 25, "smtp", "mail", "s1"},
		{"api.ledger-ltd.co.uk", 443, "tls", "data", "s2"},
	} {
		x(`INSERT INTO pqr.endpoint (supplier_id, host, port, protocol, role, source, attribution)
			VALUES ($1, $2, $3, $4, $5, 'discovered', 'own')`, "00000000-0000-4000-8000-0000000000c"+e.sup[1:], e.host, e.port, e.proto, e.role)
	}
	return &monEnv{su: su, app: app, day: time.Date(2027, 1, 19, 0, 0, 0, 0, time.UTC), targets: map[string]int64{}}
}

func (e *monEnv) loadTargets(t *testing.T) {
	rs, err := e.su.Query(`SELECT id, host, protocol FROM pqr.target`)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	for rs.Next() {
		var id int64
		var h, p string
		_ = rs.Scan(&id, &h, &p)
		e.targets[h+"/"+p] = id
	}
}

func TestPlanDay(t *testing.T) {
	e := setupMonitor(t)
	p := &Planner{DB: e.app}
	n, err := p.PlanDay(context.Background(), e.day)
	if err != nil {
		t.Fatal(err)
	}
	e.loadTargets(t)
	if len(e.targets) != 6 { // four endpoints, the zone, and the login host's identity provider; nothing of Ledger's
		t.Fatalf("targets %v", e.targets)
	}
	again, err := p.PlanDay(context.Background(), e.day)
	if err != nil || again != 0 {
		t.Fatalf("planning the day twice wrote %d more jobs (%v)", again, err)
	}
	var total int
	_ = e.su.QueryRow(`SELECT count(*) FROM pqr.mon_job`).Scan(&total)
	if total != n {
		t.Fatalf("%d written, %d in the table", n, total)
	}
	per := map[string]int{}
	conns := map[string]int{}
	rs, _ := e.su.Query(`SELECT t.host || '/' || t.protocol, j.probe, j.conns FROM pqr.mon_job j JOIN pqr.target t ON t.id = j.target_id`)
	for rs.Next() {
		var k, probe string
		var c int
		_ = rs.Scan(&k, &probe, &c)
		per[k+" "+probe]++
		conns[k] += c
	}
	rs.Close()
	for k, c := range conns {
		if c > sched.DailyCap-sched.ReprobeBudget {
			t.Errorf("%s planned %d connections", k, c)
		}
	}
	for k, want := range map[string]int{"api.payroll-co.com/tls P1a": 3, "api.payroll-co.com/tls P1b": 1, "sftp.payroll-co.com/ssh SSH": 1,
		"mx1.payroll-co.com/smtp MX": 1, "payroll-co.com/dnssec DNSKEY": 1, "login.payroll-co.com/oidc OIDC": 1} {
		if per[k] != want {
			t.Errorf("%s: %d jobs, want %d", k, per[k], want)
		}
	}
}

type sent struct {
	mu     sync.Mutex
	groups []probemsg.Group
	fail   string // a region whose queue refuses
}

func (s *sent) send(_ context.Context, region string, g probemsg.Group) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if region == s.fail {
		return fmt.Errorf("queue unavailable")
	}
	s.groups = append(s.groups, g)
	return nil
}

func TestDispatch(t *testing.T) {
	e := setupMonitor(t)
	ctx := context.Background()
	if _, err := (&Planner{DB: e.app}).PlanDay(ctx, e.day); err != nil {
		t.Fatal(err)
	}
	e.loadTargets(t)
	now := e.day.Add(12 * time.Hour)
	// Everything due now, except one job left far in the past to expire.
	if _, err := e.su.Exec(`UPDATE pqr.mon_job SET at = $1`, now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	var old int64
	_ = e.su.QueryRow(`UPDATE pqr.mon_job SET at = $1 WHERE id = (SELECT min(id) FROM pqr.mon_job) RETURNING id`, now.Add(-3*time.Hour)).Scan(&old)
	s := &sent{fail: "eu-central-1"}
	cdn := netip.MustParseAddr("192.0.2.80")
	d := &Dispatcher{DB: e.app, Send: s.send, Now: func() time.Time { return now },
		Resolve: func(_ context.Context, h string) ([]netip.Addr, error) {
			switch h {
			case "api.payroll-co.com":
				return []netip.Addr{cdn, netip.MustParseAddr("2001:db8::1")}, nil
			case "mx1.payroll-co.com":
				return nil, fmt.Errorf("NXDOMAIN")
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
		},
		CDN:       func(a netip.Addr) bool { return a == cdn },
		CheckName: func(h string) error { return nil },
	}
	st, err := d.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%+v", st)
	if st.Expired != 1 || st.Unresolved == 0 || st.SendFailed == 0 || st.Sent == 0 {
		t.Fatalf("%+v", st)
	}
	// Two regions' groups for one virtual host at once: the bucket (one a
	// second) lets one go and makes the other wait.
	if st.Waiting == 0 {
		t.Error("no group waited for its bucket")
	}
	for _, g := range s.groups {
		if err := g.Validate(); err != nil {
			t.Errorf("sent an invalid group: %v", err)
		}
		if g.Mon.Host == "api.payroll-co.com" && (!g.Mon.CDN || g.Mon.Addr != "192.0.2.80") {
			t.Errorf("CDN address not marked: %+v", g.Mon)
		}
		if g.Mon.Protocol == probemsg.ProtoOIDC && (len(g.Mon.Domains) != 1 || g.Mon.Domains[0] != "payroll-co.com") {
			t.Errorf("identity provider's domains %v", g.Mon.Domains)
		}
		if g.Region == "eu-central-1" {
			t.Error("a refused send was recorded as sent")
		}
	}
	var sentJobs, failedRegionPlanned, mxObs int
	_ = e.su.QueryRow(`SELECT count(*) FROM pqr.mon_job WHERE state = 'sent'`).Scan(&sentJobs)
	_ = e.su.QueryRow(`SELECT count(*) FROM pqr.mon_job WHERE state = 'planned' AND region = 'eu-central-1'`).Scan(&failedRegionPlanned)
	_ = e.su.QueryRow(`SELECT count(*) FROM pqr.observation WHERE outcome = 'dns_failed'`).Scan(&mxObs)
	if sentJobs == 0 || failedRegionPlanned == 0 || mxObs == 0 {
		t.Errorf("sent %d, eu-central-1 still planned %d, unresolved observations %d", sentJobs, failedRegionPlanned, mxObs)
	}
	var tokens float64
	if err := e.su.QueryRow(`SELECT tokens FROM pqr.bucket WHERE key = 'cdn:192.0.2.80'`).Scan(&tokens); err != nil {
		t.Errorf("CDN bucket untouched: %v", err)
	}
}

// result builds a monitor result for jobs, each observing class from its region.
type obsSpec struct {
	job    int64
	group  tls.CurveID
	failed bool
}

func (e *monEnv) result(t *testing.T, region string, at time.Time, target int64, specs ...obsSpec) (string, []byte) {
	hs, certs := chain(t, elliptic.P256())
	r := probemsg.Result{V: probemsg.Version3, Kind: probemsg.KindMonitor, CheckID: probemsg.MonitorID, GroupID: specs[0].job, Attempt: 1,
		Region: region, StartedAt: at, Certs: certs}
	for _, s := range specs {
		o := probemsg.MonObs{JobID: s.job, TargetID: target, Probe: "P1a", StartedAt: at, Outcome: tlsprobe.OK,
			TLS: &probemsg.Observation{Chain: hs, Result: tlsprobe.Result{Outcome: tlsprobe.OK, Version: tls.VersionTLS13, CurveID: uint16(s.group)}}}
		if s.failed {
			o.Outcome, o.TLS = tlsprobe.ConnectTimeout, nil
		}
		r.Monitor = append(r.Monitor, o)
	}
	b, _ := json.Marshal(r)
	return probemsg.MonitorResultKey(region, at, specs[0].job, 1), b
}

func (e *monEnv) sentJob(t *testing.T, target int64, region string, at time.Time, reprobe bool) int64 {
	var id int64
	err := e.su.QueryRow(`INSERT INTO pqr.mon_job (target_id, day, probe, region, at, conns, state, sent_at, reprobe)
		VALUES ($1, $2::date, 'P1a', $3, $4, 1, 'sent', $4, $5) ON CONFLICT (target_id, day, probe, region, arg, reprobe, v4_round)
		DO UPDATE SET state = 'sent', at = EXCLUDED.at RETURNING id`, target, at.Format("2006-01-02"), region, at, reprobe).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (e *monEnv) state(t *testing.T, target int64) (class, pending string) {
	var c, p sql.NullString
	_ = e.su.QueryRow(`SELECT class, pending FROM pqr.observation_state WHERE target_id = $1`, target).Scan(&c, &p)
	return c.String, p.String
}

func (e *monEnv) rescores(t *testing.T) int {
	var n int
	_ = e.su.QueryRow(`SELECT count(*) FROM job WHERE kind = $1`, KindRescoreTarget).Scan(&n)
	return n
}

func TestIngestAndChangeDetection(t *testing.T) {
	e := setupMonitor(t)
	ctx := context.Background()
	if _, err := (&Planner{DB: e.app}).PlanDay(ctx, e.day); err != nil {
		t.Fatal(err)
	}
	e.loadTargets(t)
	if _, err := e.su.Exec(`DELETE FROM pqr.mon_job`); err != nil {
		t.Fatal(err)
	}
	target := e.targets["api.payroll-co.com/tls"]
	objs := map[string][]byte{}
	clock := e.day.Add(9 * time.Hour)
	in := &Ingester{DB: e.app, Get: func(_ context.Context, k string) ([]byte, error) { return objs[k], nil }, Now: func() time.Time { return clock }}
	observe := func(region string, g tls.CurveID, reprobe bool) {
		t.Helper()
		clock = clock.Add(10 * time.Minute)
		job := e.sentJob(t, target, region, clock, reprobe)
		k, b := e.result(t, region, clock, target, obsSpec{job: job, group: g})
		objs[k] = b
		if err := in.Ingest(ctx, k); err != nil {
			t.Fatal(err)
		}
		if err := in.Ingest(ctx, k); err != nil { // S3 may deliver twice
			t.Fatal(err)
		}
	}
	hybrid := "tls|hybrid:X25519MLKEM768|ecdsa P-256>rsa 3072"
	classical := "tls|classical:X25519|ecdsa P-256>rsa 3072"

	// Day one: the first majority is the state, and the ratings are told.
	for _, r := range sched.Regions {
		observe(r, tls.X25519MLKEM768, false)
	}
	if c, p := e.state(t, target); c != hybrid || p != "" {
		t.Fatalf("state %q pending %q", c, p)
	}
	var obsCount int
	_ = e.su.QueryRow(`SELECT count(*) FROM pqr.observation WHERE target_id = $1`, target).Scan(&obsCount)
	if obsCount != 3 {
		t.Fatalf("%d observations after duplicate deliveries, want 3", obsCount)
	}
	base := e.rescores(t)
	if base != 1 {
		t.Fatalf("%d re-scores after the first state", base)
	}

	// Day two: one region flips. The majority holds; the worst shows it.
	clock = e.day.Add(33 * time.Hour)
	observe("us-east-1", tls.X25519, false)
	if c, p := e.state(t, target); c != hybrid || p != "" {
		t.Fatalf("one region moved the state: %q %q", c, p)
	}
	var worst string
	_ = e.su.QueryRow(`SELECT worst->>'class' FROM pqr.observation_state WHERE target_id = $1`, target).Scan(&worst)
	if worst != classical {
		t.Errorf("worst %q", worst)
	}

	// A second region flips: a pending change, and re-probes from the other two.
	observe("us-west-2", tls.X25519, false)
	if c, p := e.state(t, target); c != hybrid || p != classical {
		t.Fatalf("after two regions: %q pending %q", c, p)
	}
	var reprobes []string
	rs, _ := e.su.Query(`SELECT region FROM pqr.mon_job WHERE target_id = $1 AND reprobe AND state = 'planned' ORDER BY region`, target)
	for rs.Next() {
		var r string
		_ = rs.Scan(&r)
		reprobes = append(reprobes, r)
	}
	rs.Close()
	if strings.Join(reprobes, ",") != "eu-central-1,us-east-1" {
		t.Fatalf("re-probes from %v, want the two regions that did not just report", reprobes)
	}
	if e.rescores(t) != base {
		t.Fatal("a pending change was re-scored")
	}

	// One re-probe in: still waiting for the other.
	observe("us-east-1", tls.X25519, true)
	if _, p := e.state(t, target); p != classical {
		t.Fatalf("decided before the re-probes were in: pending %q", p)
	}
	// The second confirms: the state moves and the ratings are re-scored.
	observe("eu-central-1", tls.X25519, true)
	if c, p := e.state(t, target); c != classical || p != "" {
		t.Fatalf("not confirmed: %q pending %q", c, p)
	}
	if e.rescores(t) != base+1 {
		t.Fatalf("%d re-scores, want %d", e.rescores(t), base+1)
	}

	// Day three: two regions see hybrid again, but the re-probes disagree,
	// so the change lapses and nothing is re-scored.
	clock = e.day.Add(57 * time.Hour)
	observe("us-east-1", tls.X25519MLKEM768, false)
	observe("us-west-2", tls.X25519MLKEM768, false)
	if _, p := e.state(t, target); p != hybrid {
		t.Fatalf("pending %q", p)
	}
	observe("eu-central-1", tls.X25519, true)
	observe("us-east-1", tls.X25519, true)
	if c, p := e.state(t, target); c != classical || p != "" {
		t.Fatalf("a change the re-probes contradicted: %q pending %q", c, p)
	}
	if e.rescores(t) != base+1 {
		t.Fatal("a lapsed change was re-scored")
	}

	// Results that do not match their key, or name another job, are refused or ignored.
	k, b := e.result(t, "us-east-1", clock, target, obsSpec{job: 999999, group: tls.X25519})
	objs["results/monitor/us-west-2/2027-01-21/999999-1.json"] = b
	if err := in.Ingest(ctx, "results/monitor/us-west-2/2027-01-21/999999-1.json"); err == nil {
		t.Error("a result filed under another region was accepted")
	}
	objs[k] = b
	if err := in.Ingest(ctx, k); err != nil {
		t.Errorf("an unknown job: %v", err)
	}
}

// V4's rounds replace the daily plan's jobs of the same probes, stay within
// the daily cap, and each round's majority is read from that round's jobs.
func TestV4Rounds(t *testing.T) {
	e := setupMonitor(t)
	ctx := context.Background()
	p := &Planner{DB: e.app}
	start := e.day.Add(24 * time.Hour)
	// The day before and the first day are planned before V4 is set up.
	for _, d := range []time.Time{e.day, start} {
		if _, err := p.PlanDay(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	e.loadTargets(t)
	api, sftp, dnssec := e.targets["api.payroll-co.com/tls"], e.targets["sftp.payroll-co.com/ssh"], e.targets["payroll-co.com/dnssec"]
	var n int
	err := tenancyService(ctx, e.app, func(tx *sql.Tx) error {
		var err error
		n, err = ScheduleV4(ctx, tx, []int64{api, sftp, dnssec}, start, V4Rounds)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := V4Rounds * (5 + 3); n != want {
		t.Errorf("%d V4 jobs, want %d (TLS 5 a round, SSH 3, DNSSEC none)", n, want)
	}
	// Days two to seven are planned after set-up; every day's connections stay
	// within the cap less the re-probe reserve, and no daily P1a is left.
	for d := 1; d < 8; d++ {
		if _, err := p.PlanDay(ctx, start.Add(time.Duration(d)*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	rs, err := e.su.Query(`SELECT day::text, sum(conns), count(*) FILTER (WHERE probe = 'P1a' AND v4_round = 0), max(at) - min(at) < interval '24 hours'
		FROM pqr.mon_job WHERE target_id = $1 AND day BETWEEN $2::date AND $2::date + 6 GROUP BY day ORDER BY day`, api, start)
	if err != nil {
		t.Fatal(err)
	}
	days := 0
	for rs.Next() {
		var day string
		var conns, daily int
		var within bool
		_ = rs.Scan(&day, &conns, &daily, &within)
		days++
		if conns > sched.DailyCap-sched.ReprobeBudget || daily != 0 || !within {
			t.Errorf("%s: %d connections, %d daily P1a jobs left", day, conns, daily)
		}
	}
	rs.Close()
	if days != 7 {
		t.Errorf("%d days of jobs", days)
	}
	var rounds, perRound int
	_ = e.su.QueryRow(`SELECT count(DISTINCT v4_round), max(c) FROM (SELECT v4_round, count(*) c FROM pqr.mon_job WHERE target_id = $1 AND v4_round > 0
		GROUP BY v4_round) x`, api).Scan(&rounds, &perRound)
	if rounds != V4Rounds || perRound != 5 {
		t.Errorf("%d rounds of up to %d jobs", rounds, perRound)
	}
	for r := 1; r <= V4Rounds; r++ {
		for _, j := range V4Jobs(api, "tls", r, start) {
			lo := start.Add(time.Duration(r-1) * V4RoundLength)
			if j.At.Before(lo) || !j.At.Before(lo.Add(V4RoundLength)) {
				t.Fatalf("round %d job at %v outside the round", r, j.At)
			}
		}
	}

	// Round 4: two regions saw the hybrid, one the classical group.
	objs := map[string][]byte{}
	in := &Ingester{DB: e.app, Get: func(_ context.Context, k string) ([]byte, error) { return objs[k], nil }, Now: func() time.Time { return start.Add(30 * time.Hour) }}
	jobs, err := e.su.Query(`UPDATE pqr.mon_job SET state = 'sent', sent_at = at WHERE target_id = $1 AND v4_round = 4 AND probe = 'P1a'
		RETURNING id, region, at`, api)
	if err != nil {
		t.Fatal(err)
	}
	for jobs.Next() {
		var id int64
		var region string
		var at time.Time
		_ = jobs.Scan(&id, &region, &at)
		g := tls.X25519MLKEM768
		if region == "us-west-2" {
			g = tls.X25519
		}
		k, b := e.result(t, region, at, api, obsSpec{job: id, group: g})
		objs[k] = b
		if err := in.Ingest(ctx, k); err != nil {
			t.Fatal(err)
		}
	}
	jobs.Close()
	err = tenancyService(ctx, e.app, func(tx *sql.Tx) error {
		o, ok, err := RoundMajority(ctx, tx, api, 4)
		if err != nil || !ok || !strings.HasPrefix(o.Class, "tls|hybrid:X25519MLKEM768") {
			t.Errorf("round 4: %q %v %v", o.Class, ok, err)
		}
		if _, ok, err := RoundMajority(ctx, tx, api, 5); ok || err != nil {
			t.Errorf("round 5 has no observations: %v %v", ok, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func tenancyService(ctx context.Context, db *sql.DB, f func(*sql.Tx) error) error {
	return service(ctx, db, f)
}
