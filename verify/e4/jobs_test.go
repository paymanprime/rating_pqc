package e4

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/report"
)

func TestDueOn(t *testing.T) {
	last := time.Date(2027, 2, 1, 10, 0, 0, 0, time.UTC)
	days := map[string]int{}
	for _, ep := range []string{"a.example", "b.example", "c.example", "d.example", "e.example"} {
		n := 0
		for d := 0; d < 60; d++ {
			day := last.Add(time.Duration(d) * 24 * time.Hour)
			if DueOn("s1", ep, last, day) {
				if day.Sub(last) < MinAge {
					t.Errorf("%s due %v after the last evidence", ep, day.Sub(last))
				}
				if n == 0 {
					days[day.Format("Jan 2")]++
				}
				n++
			}
		}
		if n == 0 {
			t.Errorf("%s never re-challenged", ep)
		}
	}
	if len(days) < 2 {
		t.Errorf("every endpoint picked the same first day: %v", days)
	}
}

type mails struct {
	mu   sync.Mutex
	sent map[string]report.Email
}

func (m *mails) Send(_ context.Context, to string, e report.Email, _ map[string]string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent[to] = e
	return "id", nil
}

func TestRechallenge(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := e.su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	x(`INSERT INTO pqr.app_user (email, supplier_id, role) VALUES ('it@payroll.example', $1, 'supplier')`, supA)
	// Evidence 44.5 days old: on its window's last day.
	x(`INSERT INTO pqr.handshake_evidence (supplier_id, protocol, endpoint, host, port, passed, checker, record_key, record_sha256, observation, checked_at)
		VALUES ($1, 'tls', 'sftp.payroll.example', 'sftp.payroll.example', 443, true, 'e4tls/1', 'k', 'h', '{}', now() - interval '44 days 12 hours')`, supA)
	m := &mails{sent: map[string]report.Email{}}
	j := &Jobs{DB: e.app, Mail: m, Image: "img@sha256:1", Upload: "https://pqr.test/evidence/v1/records", BaseURL: "https://pqr.test"}
	q := &jobq.Queue{DB: e.app, Worker: "t"}
	j.Register(q)
	for run := 0; run < 2; run++ { // twice: the open challenge is not issued again
		if _, err := jobq.Insert(ctx, e.app, KindRechallenge, "r"+string(rune('0'+run)), struct{}{}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		if ran, err := q.RunOne(ctx); err != nil || !ran {
			t.Fatalf("run: %v %v", ran, err)
		}
	}
	var n int
	_ = e.su.QueryRow(`SELECT count(*) FROM pqr.challenge WHERE supplier_id = $1 AND scheduled AND endpoint = 'sftp.payroll.example'`, supA).Scan(&n)
	msg := m.sent["it@payroll.example"]
	if n != 1 || !strings.Contains(msg.Text, "docker run --rm img@sha256:1 tls sftp.payroll.example:443 -challenge ") {
		t.Fatalf("%d scheduled challenges; mail %q", n, msg.Text)
	}
}
