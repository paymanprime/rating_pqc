package dispute

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/probe/record"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/store/storetest"
	"github.com/paymanprime/rating_pqc/tenancy"
)

const (
	sup    = "51515151-0000-4000-8000-000000000001"
	tenant = "aaaaaaaa-0000-4000-8000-000000000001"
	user   = "c1000000-0000-4000-8000-0000000000c1"
)

type sent struct{ to, subject, text string }

type mail struct{ sent []sent }

func (m *mail) Send(_ context.Context, to string, e report.Email, _ map[string]string) (string, error) {
	m.sent = append(m.sent, sent{to, e.Subject, e.Text})
	return "id", nil
}

func TestStart(t *testing.T) {
	at := func(s string) time.Time { v, _ := time.ParseInLocation("2006-01-02 15:04", s, Eastern); return v }
	for _, c := range [][2]string{
		{"2027-02-12 16:00", "2027-02-12 16:00"}, // inside hours
		{"2027-02-12 17:30", "2027-02-16 09:00"}, // Friday evening; Monday 15 is Washington's Birthday
		{"2027-02-13 10:00", "2027-02-16 09:00"}, // Saturday
		{"2027-02-17 07:45", "2027-02-17 09:00"}, // before hours
	} {
		if got := Start(at(c[0])); !got.Equal(at(c[1])) {
			t.Errorf("Start(%s) = %s, want %s", c[0], got.In(Eastern).Format("2006-01-02 15:04"), c[1])
		}
	}
}

type env struct {
	su, app, grader *sql.DB
	mail            *mail
	jobs            *Jobs
	records         map[string][]byte
	rescored        []string
	now             time.Time
}

var supplier = tenancy.Principal{Supplier: sup, User: user, Role: tenancy.Supplier, Actor: "user:x"}

func setup(t *testing.T) *env {
	su := storetest.New(t)
	app, grader := storetest.Roles(t, su)
	for _, q := range []string{
		`INSERT INTO pqr.tenant (id, name) VALUES ('` + tenant + `', 'Bank A')`,
		`INSERT INTO pqr.supplier (id, name, domain) VALUES ('` + sup + `', 'Payroll Co', 'example.com')`,
		`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ('` + tenant + `', '` + sup + `', 1)`,
		`INSERT INTO pqr.app_user (id, email, supplier_id, role) VALUES ('` + user + `', 'sec@example.com', '` + sup + `', 'supplier')`,
		`INSERT INTO pqr.app_user (email, tenant_id, role) VALUES ('owner@bank.example', '` + tenant + `', 'owner'), ('viewer@bank.example', '` + tenant + `', 'viewer')`,
		`INSERT INTO pqr.endpoint (supplier_id, host, port, protocol, source, attribution) VALUES ('` + sup + `', 'api.example.com', 443, 'tls', 'discovered', 'own')`,
		`INSERT INTO pqr.target (host, port, protocol) VALUES ('api.example.com', 443, 'tls')`,
	} {
		if _, err := su.Exec(q); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	e := &env{su: su, app: app, grader: grader, mail: &mail{}, records: map[string][]byte{}}
	e.now, _ = time.ParseInLocation("2006-01-02 15:04", "2027-02-12 16:00", Eastern)
	e.jobs = &Jobs{DB: app, Mail: e.mail, BaseURL: "https://pqr.test", Alerts: "ops@pqr.test", Now: func() time.Time { return e.now },
		Records: func(_ context.Context, k string) ([]byte, error) {
			if b, ok := e.records[k]; ok {
				return b, nil
			}
			return nil, errors.New("no such record")
		},
		Rescore: func(_ context.Context, _ *sql.Tx, s string) error { e.rescored = append(e.rescored, s); return nil }}
	return e
}

func (e *env) open(t *testing.T, in Input) string {
	t.Helper()
	var id string
	err := tenancy.Tx(context.Background(), e.app, supplier, func(tx *sql.Tx) error {
		var err error
		id, err = Raise(context.Background(), tx, sup, user, in, e.now)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (e *env) act(id, action, outcome, text string) error {
	tx, err := e.grader.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := Act(context.Background(), tx, id, "c@pqr.test", action, outcome, text, e.now); err != nil {
		return err
	}
	return tx.Commit()
}

func (e *env) run(t *testing.T, h jobq.Handler, id string) error {
	t.Helper()
	b, _ := json.Marshal(Args{id})
	return h(context.Background(), nil, jobq.Job{Args: b})
}

func (e *env) state(t *testing.T, id string) string {
	var s string
	if err := e.su.QueryRow(`SELECT state FROM pqr.dispute WHERE id = $1`, id).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestW08: the clocks across Presidents' Day, and the two rules.
func TestW08(t *testing.T) {
	e := setup(t)
	id := e.open(t, Input{Subject: "observation", Finding: "api.example.com offers only X25519", Endpoint: "API.example.com:443/tls",
		Reason: "We enabled X25519MLKEM768 on 1 February."})
	var ack, decide time.Time
	var endpoint string
	e.su.QueryRow(`SELECT ack_due, decide_due, endpoint FROM pqr.dispute WHERE id = $1`, id).Scan(&ack, &decide, &endpoint) //nolint:errcheck
	if got := ack.In(Eastern).Format("Mon 2 Jan 15:04"); got != "Wed 17 Feb 16:00" {
		t.Errorf("acknowledgement due %s", got)
	}
	if got := decide.In(Eastern).Format("Mon 2 Jan 15:04"); got != "Mon 1 Mar 16:00" {
		t.Errorf("decision due %s", got)
	}
	if endpoint != "api.example.com:443/tls" {
		t.Errorf("endpoint %q", endpoint)
	}
	// Illegal moves are refused.
	var ue *UserError
	if err := e.act(id, "decide", "upheld", "r"); !errors.As(err, &ue) {
		t.Errorf("decided while open: %v", err)
	}
	e.now = e.now.Add(time.Hour)
	if err := e.act(id, "acknowledge", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := e.act(id, "decide", "upheld", "we were wrong"); !errors.As(err, &ue) || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("an observation decided before re-measurement: %v", err)
	}
	// The table holds the rule too, whatever the code does.
	if _, err := e.su.Exec(`UPDATE pqr.dispute SET state = 'decided', decided_at = now(), outcome = 'upheld', decision = 'x' WHERE id = $1`, id); err == nil {
		t.Error("the table let an observation be decided before re-measurement")
	}

	// Re-measurement: every region is asked to probe again, TLS with a record.
	h := e.jobs.remeasure
	if err := e.run(t, h, id); !isSnooze(err) {
		t.Fatalf("first run: %v", err)
	}
	var jobs int
	e.su.QueryRow(`SELECT count(*) FROM pqr.mon_job WHERE reprobe AND probe = 'P1a' AND arg = 'record'`).Scan(&jobs) //nolint:errcheck
	if jobs != 3 {
		t.Fatalf("%d recording re-probes queued", jobs)
	}
	// Two regions report; one recorded the handshake.
	rec := &record.Record{Target: record.Target{Host: "api.example.com", Addr: "192.0.2.10", Port: 443, Region: "us-east-1", ProberVersion: "t", ObservedAt: e.now},
		Claim: record.Claim{Group: 0x11EC, Version: 0x0304}, ToServer: []byte{1}, ToClient: []byte{2}, KeyLog: "k"}
	b, digest, err := rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	e.records[record.Key(record.KindR1, digest)] = b
	for _, r := range []struct{ region, rec string }{{"us-east-1", digest}, {"eu-central-1", ""}} {
		o := monitor.Obs{Class: "tls|hybrid:X25519MLKEM768|ecdsa P-256", Summary: "X25519MLKEM768, TLS 1.3"}
		if r.rec != "" {
			o.Facts = map[string]any{"record": r.rec}
		}
		ob, _ := json.Marshal(o)
		if _, err := e.su.Exec(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome, class, detail)
			SELECT id, $1, 'P1a', $2, 'ok', 'c', $3 FROM pqr.target`, r.region, e.now.Add(5*time.Minute), ob); err != nil {
			t.Fatal(err)
		}
	}
	e.now = e.now.Add(10 * time.Minute)
	if err := e.run(t, h, id); err != nil {
		t.Fatal(err)
	}
	if s := e.state(t, id); s != "remeasured" {
		t.Fatalf("state %s", s)
	}
	var raw []byte
	e.su.QueryRow(`SELECT remeasure_result FROM pqr.dispute WHERE id = $1`, id).Scan(&raw) //nolint:errcheck
	var rm Remeasurement
	json.Unmarshal(raw, &rm) //nolint:errcheck
	if len(rm.Measurements) != 2 || rm.Measurements[1].Record != digest || rm.Measurements[1].Body == "" {
		t.Errorf("%+v", rm)
	}
	if len(e.mail.sent) != 1 || e.mail.sent[0].to != "sec@example.com" || !strings.Contains(e.mail.sent[0].text, "X25519MLKEM768, TLS 1.3") {
		t.Errorf("supplier mail: %+v", e.mail.sent)
	}

	// Decided upheld; it cannot close without a correction.
	if err := e.act(id, "decide", "upheld", "The hybrid is offered; our observation was a day old."); err != nil {
		t.Fatal(err)
	}
	if err := e.act(id, "close", "", ""); !errors.As(err, &ue) {
		t.Errorf("an upheld dispute closed uncorrected: %v", err)
	}
	if _, err := e.su.Exec(`UPDATE pqr.dispute SET state = 'closed', closed_at = now() WHERE id = $1`, id); err == nil {
		t.Error("the table let an upheld dispute close uncorrected")
	}
	if err := e.act(id, "correct", "", "The finding is withdrawn and the endpoint re-scored."); err != nil {
		t.Fatal(err)
	}
	// The notice: a re-score, and mail to the buyer's owners and analysts (not viewers).
	if err := e.run(t, e.jobs.notice, id); err != nil {
		t.Fatal(err)
	}
	if len(e.rescored) != 1 || len(e.mail.sent) != 2 || e.mail.sent[1].to != "owner@bank.example" || !strings.Contains(e.mail.sent[1].text, "withdrawn") {
		t.Errorf("notice: %v %+v", e.rescored, e.mail.sent)
	}
	if err := e.run(t, e.jobs.notice, id); err != nil || len(e.mail.sent) != 2 {
		t.Errorf("the notice went twice: %v", err)
	}
	if err := e.act(id, "close", "", ""); err != nil {
		t.Fatal(err)
	}
	var log int
	e.su.QueryRow(`SELECT count(*) FROM pqr.dispute_log WHERE dispute_id = $1`, id).Scan(&log) //nolint:errcheck
	if log < 6 {
		t.Errorf("%d log entries", log)
	}
}

// A grade dispute needs no re-measurement; a rejected one closes without a
// correction; a late acknowledgement is logged once and alerted.
func TestRejectedAndLate(t *testing.T) {
	e := setup(t)
	id := e.open(t, Input{Subject: "grade", Finding: "L1 graded E1", Reason: "The document is signed and dated."})
	e.now = e.now.Add(6 * 24 * time.Hour) // past the two business days
	if err := e.run(t, e.jobs.late, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.run(t, e.jobs.late, ""); err != nil {
		t.Fatal(err)
	}
	if len(e.mail.sent) != 1 || e.mail.sent[0].to != "ops@pqr.test" || !strings.Contains(e.mail.sent[0].subject, "acknowledgement") {
		t.Errorf("late alerts: %+v", e.mail.sent)
	}
	if err := e.act(id, "acknowledge", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := e.act(id, "decide", "rejected", "The document is not signed."); err != nil {
		t.Fatal(err)
	}
	var ue *UserError
	if err := e.act(id, "correct", "", "x"); !errors.As(err, &ue) {
		t.Errorf("a rejected dispute corrected: %v", err)
	}
	if err := e.act(id, "close", "", ""); err != nil {
		t.Fatal(err)
	}
	// Opening checks its input.
	err := tenancy.Tx(context.Background(), e.app, supplier, func(tx *sql.Tx) error {
		_, err := Raise(context.Background(), tx, sup, user, Input{Subject: "observation", Finding: "f", Reason: "r", Endpoint: "nohost"}, e.now)
		return err
	})
	if !errors.As(err, &ue) {
		t.Errorf("an observation without an endpoint: %v", err)
	}
}

func isSnooze(err error) bool { return err != nil && strings.HasPrefix(err.Error(), "snooze") }
