package ratings

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/store/storetest"
	"github.com/paymanprime/rating_pqc/tenancy"
)

const (
	tA  = "00000000-0000-4000-8000-00000000000a"
	tB  = "00000000-0000-4000-8000-00000000000b"
	sup = "00000000-0000-4000-8000-0000000000c1"
)

type mail struct {
	mu   sync.Mutex
	sent map[string][]report.Email
}

func (m *mail) Send(_ context.Context, to string, e report.Email, _ map[string]string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent[to] = append(m.sent[to], e)
	return "id", nil
}

func majority(group string, caParam string) []byte {
	o := monitor.Obs{Class: "tls|x|" + group + caParam, Summary: group, KEX: &score.KEX{Protocol: "tls", Group: group},
		Chain: []score.Key{{Alg: "ecdsa", Param: "P-256"}, {Alg: "ecdsa", Param: caParam, CA: true}}}
	b, _ := json.Marshal(o)
	return b
}

func setup(t *testing.T) (*sql.DB, *sql.DB, *Deps, *mail) {
	t.Helper()
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	x(`INSERT INTO pqr.tenant (id, name, horizon_z) VALUES ($1, 'Alpha', 10), ($2, 'Beta', 10)`, tA, tB)
	for _, tn := range []string{tA, tB} {
		x(`INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) VALUES ($1, 'ratings', true, 't'), ($1, 'monitoring', true, 't')`, tn)
	}
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'Payroll', 'payroll-co.com')`, sup)
	x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ($1, $3, 1), ($2, $3, 1)`, tA, tB, sup)
	x(`INSERT INTO pqr.app_user (email, tenant_id, role) VALUES ('owner@alpha.example', $1, 'owner'), ('analyst@alpha.example', $1, 'analyst'),
		('viewer@alpha.example', $1, 'viewer')`, tA)
	x(`INSERT INTO pqr.endpoint (supplier_id, host, port, protocol, role, source, attribution, browser_facing)
		VALUES ($1, 'api.payroll-co.com', 443, 'tls', 'data', 'discovered', 'own', true), ($1, 'login.payroll-co.com', 443, 'tls', 'auth', 'discovered', 'own', true)`, sup)
	// Alpha also declares the api endpoint and records a seven-year data flow to it.
	x(`INSERT INTO pqr.endpoint (supplier_id, tenant_id, host, port, protocol, role, source, attribution, browser_facing)
		VALUES ($1, $2, 'api.payroll-co.com', 443, 'tls', 'data', 'buyer', 'declared', true)`, sup, tA)
	x(`INSERT INTO pqr.data_flow SELECT $1, id, 7 FROM pqr.endpoint WHERE tenant_id = $1`, tA)
	x(`INSERT INTO pqr.target (host, port, protocol) VALUES ('api.payroll-co.com', 443, 'tls'), ('login.payroll-co.com', 443, 'tls')`)
	x(`INSERT INTO pqr.observation_state (target_id, class, majority, observed_at, confirmed_at)
		SELECT id, 'c', $1, now() - interval '1 day', now() FROM pqr.target WHERE host = 'api.payroll-co.com'`, majority("X25519MLKEM768", "P-256"))
	x(`INSERT INTO pqr.observation_state (target_id, class, majority, observed_at, confirmed_at)
		SELECT id, 'c', $1, now() - interval '1 day', now() FROM pqr.target WHERE host = 'login.payroll-co.com'`, majority("X25519", "P-384"))
	// Answers: L1 graded E2, released to Alpha only; C5 (the roadmap) submitted, not yet graded.
	x(`INSERT INTO pqr.answer (id, supplier_id, question_id, body, status, dated_at, submitted_at) VALUES
		('00000000-0000-4000-8000-0000000000d1', $1, 'L1', 'inventory', 'submitted', '2026-11-01', now()),
		('00000000-0000-4000-8000-0000000000d2', $1, 'C5', 'roadmap', 'submitted', '2026-11-01', now())`, sup)
	x(`UPDATE pqr.answer SET planned_for = '2028-06-30' WHERE question_id = 'C5'`)
	x(`INSERT INTO pqr.release_grant (supplier_id, tenant_id) VALUES ($1, $2)`, sup, tA)
	x(`INSERT INTO pqr.grade_queue (id, supplier_id, answer_id, question_id, state, rubric, grade, graded_at, graded_by)
		VALUES ('00000000-0000-4000-8000-0000000000e1', $1, '00000000-0000-4000-8000-0000000000d1', 'L1', 'graded', 1, 2, now(), 'c'),
		       ('00000000-0000-4000-8000-0000000000e2', $1, '00000000-0000-4000-8000-0000000000d2', 'C5', 'queued', NULL, NULL, NULL, NULL)`, sup)
	m := &mail{sent: map[string][]report.Email{}}
	d := &Deps{DB: app, Mail: m, BaseURL: "https://pqr.test", Now: func() time.Time { return time.Now() }}
	return su, app, d, m
}

func rate(t *testing.T, d *Deps, tenant string) *Result {
	t.Helper()
	var res *Result
	err := tenancy.Tx(context.Background(), d.DB, tenancy.ForTenant(tenant), func(tx *sql.Tx) error {
		var err error
		res, err = Rate(context.Background(), tx, d, tenant, sup, d.now().Truncate(time.Microsecond))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func runJobs(t *testing.T, d *Deps) int {
	t.Helper()
	q := &jobq.Queue{DB: d.DB, Worker: "t"}
	d.Register(q)
	n := 0
	for {
		ran, err := q.RunOne(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !ran {
			return n
		}
		n++
	}
}

func TestRateAndTriage(t *testing.T) {
	su, _, d, m := setup(t)
	a := rate(t, d, tA)
	// The api endpoint is browser-facing with a P-256 CA key: Chrome's rule
	// takes effect on 15 March, within 120 days.
	if a.Placement.Class != "T0" || !strings.Contains(a.Placement.Reason, "api.payroll-co.com") {
		t.Fatalf("Alpha: %+v", a.Placement)
	}
	// L1 is released and graded for Alpha; Beta has nothing released, so
	// covers one item less. Both count the observed response to Chrome's rule.
	b := rate(t, d, tB)
	if a.Rating.Covered != 2 || b.Rating.Covered != 1 || a.Rating.Applicable != b.Rating.Applicable {
		t.Errorf("covered: Alpha %d/%d, Beta %d/%d", a.Rating.Covered, a.Rating.Applicable, b.Rating.Covered, b.Rating.Applicable)
	}
	var snap score.Snapshot
	var body []byte
	_ = su.QueryRow(`SELECT body FROM pqr.rating_snapshot WHERE id = (SELECT snapshot FROM pqr.rating WHERE id = $1)`, a.ID).Scan(&body)
	_ = json.Unmarshal(body, &snap)
	declared := 0
	for _, e := range snap.Endpoints {
		if e.ID == "api.payroll-co.com:443/tls" {
			declared++
			if !e.Declared || e.KEX == nil || e.KEX.Group != "X25519MLKEM768" {
				t.Errorf("the declared endpoint lost its observation: %+v", e)
			}
		}
	}
	if declared != 1 || len(snap.Endpoints) != 2 {
		t.Errorf("endpoints %+v", snap.Endpoints)
	}
	for _, it := range snap.Items {
		if it.ID == "C5" && (!it.Answered || it.Grade != score.E0) {
			t.Errorf("ungraded roadmap: %+v", it)
		}
		if it.ID == "L1" && (it.Grade != score.E2 || it.Rubric != 1) {
			t.Errorf("graded L1: %+v", it)
		}
	}

	var observed sql.NullTime
	_ = su.QueryRow(`SELECT observed_at FROM pqr.rating WHERE id = $1`, a.ID).Scan(&observed)
	if !observed.Valid || time.Since(observed.Time) < 23*time.Hour {
		t.Errorf("the rating's latest observation %v, want a day ago", observed)
	}

	// Recomputation reproduces the stored bits (U-13 in production).
	stored, again, err := Recompute(context.Background(), su, a.ID)
	if err != nil || stored != again || stored != Bits(a.Rating) {
		t.Fatalf("recompute: %s vs %s (%v)", stored, again, err)
	}

	// The CA moves to P-384: no dated break any more. Alpha's buyer hears of it.
	if _, err := su.Exec(`UPDATE pqr.observation_state SET majority = $1 WHERE target_id = (SELECT id FROM pqr.target WHERE host = 'api.payroll-co.com')`,
		majority("X25519MLKEM768", "P-384")); err != nil {
		t.Fatal(err)
	}
	a2 := rate(t, d, tA)
	if a2.Placement.Class == "T0" || a2.Previous != "T0" {
		t.Fatalf("after the CA change: %+v (previous %s)", a2.Placement, a2.Previous)
	}
	runJobs(t, d)
	if len(m.sent["owner@alpha.example"]) != 1 || len(m.sent["analyst@alpha.example"]) != 1 || len(m.sent["viewer@alpha.example"]) != 0 {
		t.Fatalf("mail: %v", m.sent)
	}
	e := m.sent["owner@alpha.example"][0]
	if !strings.Contains(e.Subject, "from T0 to "+a2.Placement.Class) || strings.Contains(e.Text, "Beta") {
		t.Errorf("mail %q", e.Subject)
	}
	// Re-rating with nothing changed sends nothing more.
	rate(t, d, tA)
	runJobs(t, d)
	if len(m.sent["owner@alpha.example"]) != 1 {
		t.Error("an unchanged class was mailed")
	}
}

func TestRescoreJobs(t *testing.T) {
	su, app, d, _ := setup(t)
	ctx := context.Background()
	count := func() int {
		var n int
		_ = su.QueryRow(`SELECT count(*) FROM pqr.rating`).Scan(&n)
		return n
	}
	// A graded answer re-scores every buyer with the supplier on its list.
	if _, err := jobq.Insert(ctx, app, KindRescoreSupplier, "s1", supplierArgs{Supplier: sup}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	runJobs(t, d)
	if count() != 2 {
		t.Fatalf("%d ratings after a supplier re-score, want 2", count())
	}
	// A confirmed change on a target re-scores the ratings it feeds.
	var target int64
	_ = su.QueryRow(`SELECT id FROM pqr.target WHERE host = 'login.payroll-co.com'`).Scan(&target)
	if _, err := jobq.Insert(ctx, app, "rescore_target", "t1", monitor.RescoreArgs{Target: target}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	d.Now = func() time.Time { return time.Now().Add(2 * time.Minute) } // a new minute: not coalesced
	runJobs(t, d)
	if count() != 4 {
		t.Fatalf("%d ratings after a target change, want 4", count())
	}
	// Ratings off for Beta: its daily re-score writes nothing.
	if _, err := su.Exec(`UPDATE pqr.tenant_flag SET enabled = false WHERE tenant_id = $1 AND flag = 'ratings'`, tB); err != nil {
		t.Fatal(err)
	}
	d.Now = func() time.Time { return time.Now().Add(4 * time.Minute) }
	if _, err := jobq.Insert(ctx, app, KindRescoreDaily, "d1", struct{}{}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	runJobs(t, d)
	var beta int
	_ = su.QueryRow(`SELECT count(*) FROM pqr.rating WHERE tenant_id = $1`, tB).Scan(&beta)
	if count() != 5 || beta != 2 {
		t.Fatalf("%d ratings (%d Beta's) after the daily re-score, want 5 and 2", count(), beta)
	}
}

func TestImpact(t *testing.T) {
	su, _, d, _ := setup(t)
	// The roadmap answer is waiting for its grade. Alpha has the release;
	// Beta does not, so only Alpha's band can move.
	cs, err := d.Impact(context.Background(), "00000000-0000-4000-8000-0000000000e2", 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) > 1 {
		t.Fatalf("%d buyers' bands, but only one has the answer", len(cs))
	}
	// Grading changes nothing stored.
	var n int
	_ = su.QueryRow(`SELECT count(*) FROM pqr.rating`).Scan(&n)
	if n != 0 {
		t.Error("the impact check stored a rating")
	}
	if cs, err := d.Impact(context.Background(), "00000000-0000-4000-8000-0000000000ff", 1, 2); err != nil || len(cs) != 0 {
		t.Errorf("unknown item: %v %v", cs, err)
	}
}
