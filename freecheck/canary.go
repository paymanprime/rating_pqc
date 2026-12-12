package freecheck

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/discovery/normalise"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/lab"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
)

// KindCanary is the hourly canary.
const KindCanary = "canary"

// Canary configures the hourly synthetic check: the twelve lab hosts and
// our own site, measured like any check, delivered to our own mailbox.
type Canary struct {
	Email     string // where canary reports go
	LabDomain string // the lab's names are l1.<LabDomain> to l12.<LabDomain>
	SiteHost  string // our own site, which must be class A with hybrid key exchange
}

// Hosts lists the canary's names.
func (c Canary) Hosts() []string {
	var hs []string
	for _, e := range lab.Matrix {
		hs = append(hs, e.Label+"."+c.LabDomain)
	}
	if c.SiteHost != "" {
		hs = append(hs, c.SiteHost)
	}
	return hs
}

// CreateLabCheck creates a check of the given hosts with the lab flag set
// and verifies it at once: the lab command, the canary and the load test use
// it. No quota applies and no verification email is sent.
func (d *Deps) CreateLabCheck(ctx context.Context, email string, hosts []string) (string, error) {
	return d.CreateLabCheckWith(ctx, email, hosts, "")
}

// CreateLabCheckWith is CreateLabCheck with the probe set fixed ("" follows
// probe_set_r01).
func (d *Deps) CreateLabCheckWith(ctx context.Context, email string, hosts []string, probeSet string) (string, error) {
	var lines []normalise.Line
	for i, h := range hosts {
		kind := normalise.Host
		if reg, err := normalise.PSL(h); err == nil && reg == h {
			kind = normalise.Domain
		}
		lines = append(lines, normalise.Line{No: i + 1, Raw: h, Name: h, Kind: kind, Port: 443})
	}
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return "", fmt.Errorf("bad email %q", email)
	}
	c, err := d.Create(ctx, NewCheck{Email: email, EmailDomain: email[at+1:], Source: netip.MustParseAddr("127.0.0.1"), Lines: lines, Lab: true, ProbeSet: probeSet},
		func(Created) error { return nil })
	if err != nil {
		return "", err
	}
	if _, err := d.Verify(ctx, c.VerifyToken); err != nil {
		return "", err
	}
	return c.ID, nil
}

// DropTestHour is the canary run that uses the R0.1 probe set whatever the
// flag says, so the drop test's network half runs weekly against the lab
// host on the internet (Stage 2 plan, "The lab"): Mondays at 04:00 UTC.
func DropTestHour(t time.Time) bool {
	t = t.UTC()
	return t.Weekday() == time.Monday && t.Hour() == 4
}

// ScheduleCanary queues this hour's canary.
func (d *Deps) ScheduleCanary(ctx context.Context) error {
	if d.Canary == nil {
		return nil
	}
	_, err := jobq.Insert(ctx, d.DB, KindCanary, d.now().Truncate(time.Hour).Format(time.RFC3339), struct{}{}, time.Time{})
	return err
}

// canary judges the previous canary runs, then starts a new one.
func (d *Deps) canary(ctx context.Context, tx *sql.Tx, _ jobq.Job) error {
	if d.Canary == nil {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT r.id, r.check_id, COALESCE(c.state, 'gone'), r.started_at FROM canary_run r LEFT JOIN free_check c ON c.id = r.check_id
		WHERE r.passed IS NULL ORDER BY r.id`)
	if err != nil {
		return err
	}
	type run struct {
		id      int64
		check   string
		state   string
		started time.Time
	}
	var runs []run
	for rows.Next() {
		var r run
		if err := rows.Scan(&r.id, &r.check, &r.state, &r.started); err != nil {
			rows.Close()
			return err
		}
		runs = append(runs, r)
	}
	rows.Close()
	for _, r := range runs {
		if r.state != StateDelivered && d.now().Sub(r.started) < 70*time.Minute {
			continue // still running
		}
		passed, classes, detail, err := d.judgeCanary(ctx, tx, r.check, r.state)
		if err != nil {
			return err
		}
		cj, _ := json.Marshal(classes)
		var prev []byte
		_ = tx.QueryRowContext(ctx, `SELECT classes FROM canary_run WHERE passed IS NOT NULL ORDER BY id DESC LIMIT 1`).Scan(&prev)
		changed := 0.0
		if prev != nil && !sameClasses(prev, classes) {
			changed = 1
			detail = strings.TrimSpace(detail + " a canary endpoint changed class since the last run;")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE canary_run SET passed = $2, classes = $3, detail = $4 WHERE id = $1`, r.id, passed, cj, detail); err != nil {
			return err
		}
		failed := 0.0
		if !passed {
			failed = 1
			d.log().Error("canary failed", "check", r.check, "detail", detail)
		}
		d.metric(ctx, "CanaryFailed", failed)
		d.metric(ctx, "CanaryClassChanged", changed)
	}
	id, err := d.createLabCheckTx(ctx, tx)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO canary_run (check_id) VALUES ($1)`, id)
	return err
}

// createLabCheckTx creates the canary's check inside the job's transaction.
func (d *Deps) createLabCheckTx(ctx context.Context, tx *sql.Tx) (string, error) {
	id, err := newUUID()
	if err != nil {
		return "", err
	}
	email := d.Canary.Email
	dom := email[strings.LastIndex(email, "@")+1:]
	verify := RandomToken()
	var probeSet *string
	if DropTestHour(d.now()) {
		ps := probemsg.ProbeSetR01
		probeSet = &ps
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO free_check (id, email, email_domain, source_net, state, verify_hash, status_hash, lab, verified_at, probe_deadline, probe_set)
		VALUES ($1, $2, $3, '127.0.0.0/24', 'verified', $4, $5, true, $6, $7, $8)`,
		id, email, dom, Hash(verify), Hash(d.StatusToken(id)), d.now(), d.now().Add(ProbeDeadline), probeSet); err != nil {
		return "", err
	}
	for i, h := range d.Canary.Hosts() {
		reg, _ := normalise.PSL(h)
		kind := "host"
		if reg == h {
			kind = "domain"
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO check_line (check_id, line_no, raw, name, kind, domain) VALUES ($1, $2, $3, $3, $4, $5)`,
			id, i+1, h, kind, reg); err != nil {
			return "", err
		}
	}
	_, err = jobq.Insert(ctx, tx, KindPlanDiscovery, id, checkArgs{id}, time.Time{})
	return id, err
}

func (d *Deps) judgeCanary(ctx context.Context, tx *sql.Tx, checkID, state string) (bool, map[string]string, string, error) {
	classes := map[string]string{}
	if state != StateDelivered {
		return false, classes, fmt.Sprintf("canary check ended %s;", state), nil
	}
	var probeSet sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT probe_set FROM free_check WHERE id = $1`, checkID).Scan(&probeSet); err != nil {
		return false, nil, "", err
	}
	dropTest := probeSet.String == probemsg.ProbeSetR01
	rows, err := tx.QueryContext(ctx, `SELECT e.host, e.status, COALESCE(e.class, ''), COALESCE(array_agg(f.code) FILTER (WHERE f.code IS NOT NULL), '{}')
		FROM endpoint e LEFT JOIN finding f ON f.endpoint_id = e.id WHERE e.check_id = $1 GROUP BY e.id`, checkID)
	if err != nil {
		return false, nil, "", err
	}
	defer rows.Close()
	var problems []string
	seen := map[string]bool{}
	for rows.Next() {
		var host, status, class string
		var codes []string
		if err := rows.Scan(&host, &status, &class, pq.Array(&codes)); err != nil {
			return false, nil, "", err
		}
		seen[host] = true
		classes[host] = class
		if status != classify.StatusMeasured {
			problems = append(problems, fmt.Sprintf("%s %s;", host, status))
			continue
		}
		if host == d.Canary.SiteHost {
			if err := (lab.Expect{ID: "site", About: "our own site", Want: classify.ClassA, Findings: []string{"HYB"}}).Check(classify.Class(class[0]), codes); err != nil {
				problems = append(problems, err.Error()+";")
			}
			continue
		}
		if e, ok := lab.Expected(host, d.Canary.LabDomain); ok {
			if err := e.Check(classify.Class(class[0]), codes); err != nil {
				problems = append(problems, err.Error()+";")
			}
			if want, ok := lab.DropTest[e.ID]; ok && dropTest {
				if err := (lab.Expect{ID: e.ID, About: "drop test", Want: classify.Class(class[0]), Findings: want.Has, Not: want.Not}).Check(classify.Class(class[0]), codes); err != nil {
					problems = append(problems, "drop test: "+err.Error()+";")
				}
			}
		}
	}
	for _, h := range d.Canary.Hosts() {
		if !seen[h] {
			problems = append(problems, h+" not found;")
		}
	}
	sort.Strings(problems)
	return len(problems) == 0, classes, strings.Join(problems, " "), rows.Err()
}

func sameClasses(prev []byte, now map[string]string) bool {
	var p map[string]string
	if json.Unmarshal(prev, &p) != nil {
		return true
	}
	for h, c := range now {
		if old, ok := p[h]; ok && old != c {
			return false
		}
	}
	return true
}

// RunCanary creates a canary check now and waits for its verdict: the deploy
// runs it after updating the services and rolls back if it fails.
func (d *Deps) RunCanary(ctx context.Context, poll time.Duration) (bool, string, error) {
	if d.Canary == nil {
		return false, "", fmt.Errorf("no canary configured")
	}
	id, err := d.CreateLabCheck(ctx, d.Canary.Email, d.Canary.Hosts())
	if err != nil {
		return false, "", err
	}
	for {
		var state string
		if err := d.DB.QueryRowContext(ctx, `SELECT state FROM free_check WHERE id = $1`, id).Scan(&state); err != nil {
			return false, "", err
		}
		if state == StateDelivered || state == StateFailed || state == StateExpired {
			var passed bool
			var detail string
			err := storeTx(ctx, d.DB, func(tx *sql.Tx) error {
				var err error
				passed, _, detail, err = d.judgeCanary(ctx, tx, id, state)
				return err
			})
			return passed, fmt.Sprintf("check %s: %s", id, detail), err
		}
		select {
		case <-ctx.Done():
			return false, fmt.Sprintf("check %s still %s", id, state), ctx.Err()
		case <-time.After(poll):
		}
	}
}
