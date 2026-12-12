package monitor

import (
	"context"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
)

// Stage 5: the weekly MTC detection on browser-facing TLS targets, once a
// week per target; and a stack that defers to the other region's skips the
// targets that stack observed, and applies its observations instead.
func TestPlanMTCAndDeferral(t *testing.T) {
	e := setupMonitor(t)
	// Over one ISO week, each TLS target gets exactly one MTC job; with MTC
	// off, none.
	monday := time.Date(2027, 7, 5, 0, 0, 0, 0, time.UTC)
	for id := int64(1); id <= 50; id++ {
		n := 0
		for d := 0; d < 7; d++ {
			js := PlanMTC(id, monday.AddDate(0, 0, d))
			for _, j := range js {
				if j.Probe != probemsg.ProbeMTC || j.Conns != 2 || !j.At.After(monday.AddDate(0, 0, d).Add(-time.Second)) {
					t.Fatalf("job %+v", j)
				}
			}
			n += len(js)
		}
		if n != 1 {
			t.Fatalf("target %d: %d MTC jobs in a week", id, n)
		}
	}
	p := &Planner{DB: e.app, MTC: true}
	week := 0
	for d := 0; d < 7; d++ {
		if _, err := p.PlanDay(context.Background(), e.day.AddDate(0, 0, d)); err != nil {
			t.Fatal(err)
		}
	}
	_ = e.su.QueryRow(`SELECT count(*) FROM pqr.mon_job j JOIN pqr.target t ON t.id = j.target_id WHERE j.probe = 'MTC'`).Scan(&week)
	var browser int
	_ = e.su.QueryRow(`SELECT count(DISTINCT t.id) FROM pqr.target t JOIN pqr.endpoint e ON e.host = t.host AND e.port = t.port
		AND e.protocol = 'tls' AND e.browser_facing WHERE t.protocol = 'tls'`).Scan(&browser)
	if browser == 0 || week < browser || week > 2*browser { // seven days may span two ISO weeks
		t.Errorf("%d MTC jobs over seven days for %d browser-facing targets", week, browser)
	}

	// Deferral: the EU stack observed the api host; the US stack does not plan it.
	if _, err := e.su.Exec(`DELETE FROM pqr.mon_job`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.su.Exec(`INSERT INTO obs.observation (id, stack, host, port, protocol, probe, region, at, outcome, class)
		VALUES (gen_random_uuid(), 'eu', 'api.payroll-co.com', 443, 'tls', 'P1a', 'eu-central-1', now() - interval '3 hours', 'ok', 'hybrid')`); err != nil {
		t.Fatal(err)
	}
	us := &Planner{DB: e.app, DeferTo: "eu"}
	if _, err := us.PlanDay(context.Background(), e.day); err != nil {
		t.Fatal(err)
	}
	var api, others int
	_ = e.su.QueryRow(`SELECT count(*) FILTER (WHERE t.host = 'api.payroll-co.com'), count(*) FILTER (WHERE t.host <> 'api.payroll-co.com')
		FROM pqr.mon_job j JOIN pqr.target t ON t.id = j.target_id`).Scan(&api, &others)
	if api != 0 || others == 0 {
		t.Errorf("deferring: %d jobs for the EU's host, %d for the rest", api, others)
	}

	// The EU's observation, arriving by replication, is applied here.
	if _, err := e.su.Exec(`INSERT INTO pqr.obs_inbox (id) SELECT id FROM obs.observation WHERE stack = 'eu'`); err != nil {
		t.Fatal(err)
	}
	n, err := ApplyShared(context.Background(), e.app, 100, time.Now())
	if err != nil || n != 1 {
		t.Fatalf("applied %d, %v", n, err)
	}
	var shared int
	_ = e.su.QueryRow(`SELECT count(*) FROM pqr.observation WHERE shared_id IS NOT NULL AND region = 'eu-central-1'`).Scan(&shared)
	var left int
	_ = e.su.QueryRow(`SELECT count(*) FROM pqr.obs_inbox`).Scan(&left)
	if shared != 1 || left != 0 {
		t.Errorf("%d shared observations recorded, %d left in the inbox", shared, left)
	}
}

// TestResidencyGuardJob: the hourly guard reports zero as built, and a
// violation once one exists, as the service role (pqr_app) sees it.
func TestResidencyGuardJob(t *testing.T) {
	e := setupMonitor(t)
	var got []float64
	d := &Deps{DB: e.app, Metric: func(_ context.Context, name string, v float64) {
		if name == "ResidencyViolations" {
			got = append(got, v)
		}
	}}
	ctx := context.Background()
	if err := d.residencyGuard(ctx, nil, jobq.Job{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.su.Exec(`ALTER TABLE obs.observation ADD COLUMN contact_email text`); err != nil {
		t.Fatal(err)
	}
	if err := d.residencyGuard(ctx, nil, jobq.Job{}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != 0 || got[1] != 1 {
		t.Fatalf("ResidencyViolations reported %v, want [0 1]", got)
	}
}
