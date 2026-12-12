package tenancy_test

// Stage 4's tables in the tenancy suite: seeds, the read rule for each, the
// positive counts, and the writes each principal must and must not make.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/paymanprime/rating_pqc/tenancy"
)

// readColumns: tables whose rows the suite reads by named columns, because a
// column of theirs is not granted to the application (webhook secrets).
var readColumns = map[string]string{
	"webhook": "id, tenant_id, url, events, rotated_at, created_by, created_at, disabled_at",
}

var emailOf = map[string]string{UA: "owner@a.example", UAan: "analyst@a.example", UAvw: "viewer@a.example",
	UB: "owner@b.example", US1: "it@payroll.example", US2: "it@ledger.example"}

func rnd(n int) []byte { b := make([]byte, n); rand.Read(b); return b } //nolint:errcheck

func seedStage4(t *testing.T, e *env, x func(string, ...any), id func(string) string) {
	t.Helper()
	x(`INSERT INTO pqr.challenge (value, supplier_id, tenant_id, endpoint, protocol, issued_by, expires_at) VALUES
		($1, $4, NULL, 'sftp.payroll.example', 'tls', 'user:s1', now() + interval '1 hour'),
		($2, $4, $5, 'sftp.payroll.example', 'tls', 'user:a', now() + interval '1 hour'),
		($3, $6, NULL, 'mx.mailer.example:22', 'ssh', 'service', now() + interval '1 hour')`, rnd(32), rnd(32), rnd(16), S1, A, S3)
	for _, h := range []struct{ name, sup, ten string }{{"he_s1", S1, ""}, {"he_s1_A", S1, A}, {"he_s1_B", S1, B}, {"he_s3", S3, ""}} {
		x(`INSERT INTO pqr.handshake_evidence (id, supplier_id, tenant_id, protocol, endpoint, host, port, passed, checker,
			kex, record_key, record_sha256, observation) VALUES ($1, $2, NULLIF($3, '')::uuid, 'tls', 'sftp.payroll.example:443',
			'sftp.payroll.example', 443, true, 'e4tls/1', 'X25519MLKEM768', 'evidence/x', 'h', '{}')`, id(h.name), h.sup, h.ten)
	}
	x(`INSERT INTO pqr.verification (id, supplier_id, artefact_id, answer_id, question_id, kind, verifier, input_sha256, passed, grade, rubric)
		VALUES ($1, $3, $4, $5, 'Q0', 'cbom', 'cbom/1', 'h', true, 3, 1),
		       ($2, $6, $7, NULL, 'L1', 'cbom', 'cbom/1', 'h', false, NULL, NULL)`,
		id("vf_s1"), id("vf_s3"), S1, e.ids["f_s1_granted"], e.ids["q0"], S3, e.ids["f_s3"])
	x(`INSERT INTO pqr.cmvp_certificate (cert, status, vendor, module, page_sha256, source) VALUES (4282, 'Active', 'V', 'M', 'h', 'nist')`)
	x(`INSERT INTO pqr.agent_run (id, supplier_id, artefact_id, model, prompt, input_sha256) VALUES ($1, $2, $3, 'm', 'p1', 'h')`,
		id("run_s1"), S1, e.ids["f_s1_granted"])
	x(`INSERT INTO pqr.agent_proposal (id, run_id, supplier_id, artefact_id, question_id, rubric, grade) VALUES ($1, $2, $3, $4, 'Q0', 1, 2)`,
		id("ap_s1"), e.ids["run_s1"], S1, e.ids["f_s1_granted"])
	for _, d := range []struct{ name, sup, by string }{{"d_s1", S1, US1}, {"d_s3", S3, US2}} {
		x(`INSERT INTO pqr.dispute (id, supplier_id, opened_by, subject, finding, endpoint, reason, clock_start, ack_due, decide_due)
			VALUES ($1, $2, $3, 'observation', 'classical key exchange', 'api.payroll.example:443/tls', 'we moved to hybrid',
			now(), now() + interval '2 days', now() + interval '14 days')`, id(d.name), d.sup, d.by)
		x(`INSERT INTO pqr.dispute_log (dispute_id, supplier_id, actor, state) VALUES ($1, $2, 'user', 'open')`, e.ids[d.name], d.sup)
	}
	x(`INSERT INTO pqr.correction (dispute_id, supplier_id, finding, description) VALUES ($1, $2, 'f', 'd')`, e.ids["d_s1"], S1)
	x(`INSERT INTO pqr.endpoint_role VALUES ($1, $2, 'data', $3), ($4, $2, 'auth', $5)`, A, e.ids["e_s1_pub1"], UA, B, UB)
	x(`INSERT INTO pqr.api_key (id, tenant_id, name, scopes, secret_sha256, created_by) VALUES
		('aaaaaaaaaaaaaaaaaaaaaaaa', $1, 'ci', '{read}', $3, $4), ('bbbbbbbbbbbbbbbbbbbbbbbb', $2, 'ci', '{read,write}', $3, $5)`,
		A, B, rnd(32), UA, UB)
	x(`INSERT INTO pqr.webhook (id, tenant_id, url, events, secret, created_by) VALUES
		($1, $3, 'https://hooks.a.example/pqr', '{rating.changed}', $5, $6), ($2, $4, 'https://hooks.b.example/pqr', '{rating.changed}', $5, $7)`,
		id("wh_A"), id("wh_B"), A, B, rnd(32), UA, UB)
	x(`INSERT INTO pqr.webhook_delivery (id, webhook_id, tenant_id, event, body) VALUES ('d-a', $1, $2, 'rating.changed', '{}'),
		('d-b', $3, $4, 'rating.changed', '{}')`, e.ids["wh_A"], A, e.ids["wh_B"], B)
	x(`INSERT INTO pqr.export (id, tenant_id, as_of, requested_by) VALUES ($1, $3, current_date, $4), ($2, $5, current_date, $6)`,
		id("x_A"), id("x_B"), A, UA, B, UB)
	x(`INSERT INTO pqr.sso_connection (id, tenant_id, organization_id) VALUES ('conn_a', $1, 'org_a'), ('conn_b', $2, 'org_b')`, A, B)
	x(`INSERT INTO pqr.tenant_domain (tenant_id, domain, token, added_by, verified_at) VALUES ($1, 'a.example', 't', $3, now()),
		($2, 'b.example', 't', $4, NULL)`, A, B, UA, UB)
	for _, em := range []string{"owner@a.example", "it@payroll.example", "owner@b.example"} {
		x(`INSERT INTO pqr.passkey (id, email, public_key, alg) VALUES ($1, $2, '\x00', -7)`, rnd(16), em)
	}
	x(`INSERT INTO pqr.webauthn_challenge VALUES ($1, 'owner@a.example', 'assert', '\x03', now() + interval '5 minutes')`, rnd(32))
	x(`INSERT INTO pqr.v3_pair (id, run, queue_id, stratum, position) VALUES ($1, 'r1', $2, 'core5/E2', 1)`, id("v3"), e.ids["gq"])
	x(`INSERT INTO pqr.v3_grade (pair_id, grader, rubric, grade) VALUES ($1, 'C', 1, 2), ($1, 'X', 0.5, 2)`, e.ids["v3"])
}

func (e *env) allowedStage4(pr principal, table string, r row, onList func(string) bool, answersTo map[string]string) bool {
	p := pr.p
	buyer := p.Tenant != "" && p.Supplier == ""
	contact := p.Role == tenancy.Supplier
	service := p.Role == tenancy.Service
	signer := pr.db == "grader"
	owner := buyer && p.Role == tenancy.Owner
	own := contact && r["supplier_id"] == p.Supplier
	switch table {
	case "challenge":
		return own || (buyer && r["tenant_id"] == p.Tenant) || service
	case "handshake_evidence":
		return own || service || signer || (buyer && r["tenant_id"] == p.Tenant) ||
			(buyer && r["tenant_id"] == "" && answersTo[r["supplier_id"]] == p.Tenant && onList(r["supplier_id"]))
	case "verification":
		return own || service || signer || (buyer && answersTo[r["supplier_id"]] == p.Tenant)
	case "cmvp_certificate":
		return p.Role != "" || signer
	case "agent_run", "agent_proposal", "v3_pair":
		return service || signer
	case "dispute", "correction":
		return own || service || signer || (buyer && onList(r["supplier_id"]))
	case "dispute_log":
		return own || service || signer
	case "endpoint_role", "export":
		return buyer && r["tenant_id"] == p.Tenant
	case "api_key":
		return owner && r["tenant_id"] == p.Tenant
	case "webhook":
		return ((owner || p.Role == tenancy.System) && r["tenant_id"] == p.Tenant) || service
	case "webhook_delivery", "sso_connection", "tenant_domain":
		return (owner && r["tenant_id"] == p.Tenant) || service
	case "passkey":
		return p.User != "" && r["email"] == emailOf[p.User]
	case "v3_grade":
		return service || (signer && r["grader"] == "unknown")
	}
	return e.allowedStage5(pr, table, r, onList)
}

var wantStage4 = map[string]int{
	"A-owner/challenge": 1, "S1-contact/challenge": 2, "service/challenge": 3, "S2-contact/challenge": 0,
	"A-owner/handshake_evidence": 2, "B-owner/handshake_evidence": 1, "S1-contact/handshake_evidence": 3,
	"service/handshake_evidence": 4, "signer/handshake_evidence": 4, "worker-A/handshake_evidence": 2,
	"A-owner/verification": 1, "B-owner/verification": 0, "S1-contact/verification": 1, "signer/verification": 2,
	"A-owner/cmvp_certificate": 1, "signer/cmvp_certificate": 1,
	"A-owner/agent_run": 0, "S1-contact/agent_run": 0, "signer/agent_run": 1, "signer/agent_proposal": 1, "service/agent_proposal": 1,
	"A-owner/dispute": 1, "B-owner/dispute": 2, "S1-contact/dispute": 1, "signer/dispute": 2, "S1-contact/dispute_log": 1,
	"A-owner/dispute_log": 0, "A-owner/correction": 1, "B-owner/correction": 1, "S2-contact/correction": 0,
	"A-owner/endpoint_role": 1, "worker-A/endpoint_role": 1, "S1-contact/endpoint_role": 0,
	"A-owner/api_key": 1, "A-analyst/api_key": 0, "worker-A/api_key": 0, "service/api_key": 0,
	"A-owner/webhook": 1, "A-viewer/webhook": 0, "worker-A/webhook": 1, "service/webhook": 2, "A-owner/webhook_delivery": 1, "service/webhook_delivery": 2,
	"A-viewer/export": 1, "worker-A/export": 1, "S1-contact/export": 0,
	"A-owner/sso_connection": 1, "A-analyst/sso_connection": 0, "A-owner/tenant_domain": 1,
	"A-owner/passkey": 1, "A-analyst/passkey": 0, "S1-contact/passkey": 1, "worker-A/passkey": 0, "service/passkey": 0,
	"A-owner/webauthn_challenge": -1, "service/webauthn_challenge": -1,
	"signer/v3_pair": 1, "service/v3_grade": 2, "signer/v3_grade": 0,
}

func (e *env) checkWritesStage4(t *testing.T, c *checker) {
	ownerA, analystA, viewerA, ownerB, s1, s2, worker, svc, signer := principals[0], principals[1], principals[2], principals[3],
		principals[4], principals[5], principals[6], principals[7], principals[9]
	is1 := func(got string) bool { return got == "1" }
	none := func(got string) bool { return got == "0" || got == "denied" || strings.HasPrefix(got, "error") }

	// Evidence and verifier results come from the service alone.
	for _, pr := range []principal{ownerA, s1, worker} {
		got := e.try(t, pr, `INSERT INTO pqr.verification (supplier_id, question_id, kind, verifier, input_sha256, passed, grade, rubric)
			VALUES ($1, 'L1', 'cbom', 'cbom/1', 'h', true, 3, 1)`, S1)
		c.ok(!is1(got), "%s wrote a verification", pr.label)
		got = e.try(t, pr, `INSERT INTO pqr.handshake_evidence (supplier_id, protocol, endpoint, host, port, passed, checker, record_key, record_sha256, observation)
			VALUES ($1, 'tls', 'x:443', 'x', 443, true, 'e4tls/1', 'k', 'h', '{}')`, S1)
		c.ok(!is1(got), "%s wrote handshake evidence", pr.label)
		got = e.try(t, pr, `UPDATE pqr.challenge SET used_at = NULL`)
		c.ok(none(got), "%s changed challenges: %s", pr.label, got)
	}
	// Challenges: the supplier for itself, a buyer for a supplier on its list.
	for _, w := range []struct {
		pr   principal
		sup  string
		want bool
	}{{s1, S1, true}, {s1, S2, false}, {ownerA, S1, true}, {ownerA, S3, false}, {viewerA, S1, false}, {worker, S1, false}, {svc, S3, true}} {
		got := e.try(t, w.pr, `SELECT pqr.challenge_issue($1, $2, 'sftp.example', 'tls', interval '1 hour')`, rnd(32), w.sup)
		c.ok((got == "1") == w.want, "%s issuing a challenge for %s gave %s", w.pr.label, w.sup, got)
	}
	got := e.try(t, s1, `SELECT pqr.challenge_issue($1, $2, 'sftp.example', 'tls', interval '25 hours')`, rnd(32), S1)
	c.ok(strings.HasPrefix(got, "error"), "a 25-hour challenge gave %s", got)
	got = e.try(t, s1, `SELECT pqr.challenge_issue($1, $2, 'sftp.example', 'tls', interval '1 hour')`, rnd(16), S1)
	c.ok(strings.HasPrefix(got, "error"), "a 16-byte TLS challenge gave %s", got)
	got = e.try(t, s1, `SELECT * FROM pqr.challenge_spend('\x00', 'x')`)
	c.ok(got == "0", "a supplier spending a challenge gave %s", got)

	// Grades: a supplier queues for the signer only; the signer grades E0 to
	// E2 and records an assessor's E4 on X2 only; verified grades are applied
	// by the service and cannot be edited by the signer.
	got = e.try(t, s1, `INSERT INTO pqr.grade_queue (supplier_id, answer_id, question_id, source, verifier, verification_id)
		VALUES ($1, $2, 'Q1', 'verifier', 'cbom/1', $3)`, S1, e.ids["q1"], e.ids["vf_s1"])
	c.ok(!is1(got), "S1 queued a verifier's item")
	got = e.try(t, signer, `UPDATE pqr.grade_queue SET rubric = 1, grade = 3, graded_by = 'C', graded_at = now(), state = 'graded'`)
	c.ok(strings.HasPrefix(got, "error"), "the signer graded E3: %s", got)
	got = e.try(t, signer, `SELECT pqr.grade_assessed($1, 'Acme Assurance', 1, 'r', 'C', 3, '[]')`, e.ids["gq"])
	c.ok(got == "1", "grade_assessed ran: %s", got)
	var assessed bool
	tx := e.tx(t, signer)
	tx.QueryRow(`SELECT pqr.grade_assessed($1, 'Acme Assurance', 1, 'r', 'C', 3, '[]')`, e.ids["gq"]).Scan(&assessed) //nolint:errcheck
	tx.Rollback()                                                                                                     //nolint:errcheck
	c.ok(!assessed, "an assessor's E4 was recorded on a question other than X2")
	got = e.try(t, s1, `SELECT pqr.grade_assessed($1, 'Me', 1, 'r', 'C', 3, '[]')`, e.ids["gq"])
	c.ok(got == "denied", "a supplier recorded an assessment: %s", got)
	got = e.try(t, ownerA, `SELECT pqr.grade_verified($1, false, false)`, e.ids["vf_s1"])
	c.ok(strings.HasPrefix(got, "error") || got == "denied", "a buyer applied a verified grade: %s", got)
	ctx := context.Background()
	err := tenancy.Tx(ctx, e.app, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var q string
		if err := tx.QueryRow(`SELECT pqr.grade_verified($1, true, false)`, e.ids["vf_s1"]).Scan(&q); err != nil {
			return err
		}
		if q != e.ids["gq"] {
			return fmt.Errorf("the verifier's proposal took queue item %s, want the open one %s", q, e.ids["gq"])
		}
		return nil
	})
	c.ok(err == nil, "grade_verified as a proposal: %v", err)
	if err == nil {
		got = e.try(t, signer, `UPDATE pqr.grade_queue SET grade = 2 WHERE id = $1`, e.ids["gq"])
		c.ok(!is1(got), "the signer edited a verified proposal: %s", got)
		got = e.try(t, signer, `UPDATE pqr.grade_queue SET state = 'graded', graded_by = 'C', graded_at = now(), band_change_confirmed = true WHERE id = $1`, e.ids["gq"])
		c.ok(got == "1", "the signer could not confirm a verified proposal: %s", got)
		// Declining the proposal sends the answer back to the signer's queue.
		var declined sql.NullString
		var source string
		tx := e.tx(t, signer)
		err := tx.QueryRow(`SELECT pqr.grade_declined($1, 'C', 'r')`, e.ids["gq"]).Scan(&declined)
		if err == nil && declined.Valid {
			err = tx.QueryRow(`SELECT source FROM pqr.grade_queue WHERE id = $1 AND state = 'queued'`, declined.String).Scan(&source)
		}
		tx.Rollback() //nolint:errcheck
		c.ok(err == nil && source == "signer", "declining a proposal: %v %q %v", declined, source, err)
		got = e.try(t, s1, `SELECT pqr.grade_declined($1, 'C', 'r')`, e.ids["gq"])
		c.ok(got == "denied", "a supplier declined a grade: %s", got)
	}

	// Disputes: a supplier opens its own, as itself; the table holds the rules.
	got = e.try(t, s1, `INSERT INTO pqr.dispute (supplier_id, opened_by, subject, finding, reason, clock_start, ack_due, decide_due)
		VALUES ($1, $2, 'grade', 'f', 'r', now(), now(), now())`, S1, US1)
	c.ok(got == "1", "S1 could not open a dispute: %s", got)
	for _, w := range [][2]string{{S2, US1}, {S1, US2}} {
		got = e.try(t, s1, `INSERT INTO pqr.dispute (supplier_id, opened_by, subject, finding, reason, clock_start, ack_due, decide_due)
			VALUES ($1, $2, 'grade', 'f', 'r', now(), now(), now())`, w[0], w[1])
		c.ok(!is1(got), "S1 opened a dispute as %s for %s", w[1], w[0])
	}
	got = e.try(t, s1, `UPDATE pqr.dispute SET state = 'closed'`)
	c.ok(none(got), "S1 moved its dispute: %s", got)
	got = e.try(t, signer, `UPDATE pqr.dispute SET state = 'decided', acked_at = now(), acked_by = 'C', decided_at = now(), decided_by = 'C',
		outcome = 'upheld', decision = 'x' WHERE id = $1`, e.ids["d_s1"])
	c.ok(strings.HasPrefix(got, "error"), "an observation was decided before it was re-measured: %s", got)
	_, err = e.su.Exec(`UPDATE pqr.dispute SET state = 'decided', acked_at = now(), remeasured_at = now(), decided_at = now(),
		outcome = 'upheld', decision = 'x' WHERE id = $1`, e.ids["d_s3"])
	c.ok(err == nil, "seed: %v", err)
	got = e.try(t, signer, `UPDATE pqr.dispute SET state = 'closed', closed_at = now() WHERE id = $1`, e.ids["d_s3"])
	c.ok(strings.HasPrefix(got, "error"), "an upheld dispute closed without a correction: %s", got)

	// Keys, hooks, domains and exports.
	got = e.try(t, ownerA, `INSERT INTO pqr.api_key (id, tenant_id, name, scopes, secret_sha256, created_by) VALUES ('cccccccccccccccccccccccc', $1, 'x', '{read}', $2, $3)`, B, rnd(32), UA)
	c.ok(!is1(got), "A's owner made a key for B")
	got = e.try(t, analystA, `INSERT INTO pqr.api_key (id, tenant_id, name, scopes, secret_sha256, created_by) VALUES ('cccccccccccccccccccccccc', $1, 'x', '{read}', $2, $3)`, A, rnd(32), UAan)
	c.ok(!is1(got), "an analyst made a key")
	got = e.try(t, ownerA, `INSERT INTO pqr.api_key (id, tenant_id, name, scopes, secret_sha256, created_by) VALUES ('cccccccccccccccccccccccc', $1, 'x', '{admin}', $2, $3)`, A, rnd(32), UA)
	c.ok(!is1(got), "a key with an unknown scope")
	got = e.try(t, ownerA, `INSERT INTO pqr.api_key (id, tenant_id, name, scopes, secret_sha256, created_by) VALUES ('cccccccccccccccccccccccc', $1, 'x', '{read}', $2, $3)`, A, rnd(32), UA)
	c.ok(is1(got), "A's owner could not make a key: %s", got)
	got = e.try(t, ownerA, `UPDATE pqr.api_key SET revoked_at = now() WHERE tenant_id = $1`, B)
	c.ok(none(got), "A's owner revoked B's keys: %s", got)
	got = e.try(t, ownerA, `UPDATE pqr.webhook SET url = 'https://evil.example/' WHERE tenant_id = $1`, B)
	c.ok(none(got), "A's owner re-pointed B's webhook: %s", got)
	got = e.try(t, ownerA, `SELECT secret FROM pqr.webhook`)
	c.ok(got == "denied", "a webhook secret was readable: %s", got)
	got = e.try(t, ownerA, `SELECT * FROM pqr.webhook_secrets($1)`, e.ids["wh_A"])
	c.ok(got == "0", "webhook_secrets answered a buyer: %s", got)
	got = e.try(t, worker, `INSERT INTO pqr.webhook_delivery (id, webhook_id, tenant_id, event, body) VALUES ('x1', $1, $2, 'e', '{}')`, e.ids["wh_B"], A)
	c.ok(!is1(got), "A's worker queued a delivery to B's hook")
	got = e.try(t, worker, `INSERT INTO pqr.webhook_delivery (id, webhook_id, tenant_id, event, body) VALUES ('x1', $1, $2, 'e', '{}')`, e.ids["wh_A"], A)
	c.ok(is1(got), "A's worker could not queue a delivery: %s", got)
	got = e.try(t, ownerA, `INSERT INTO pqr.tenant_domain (tenant_id, domain, token, added_by, verified_at) VALUES ($1, 'b.example', 't', $2, now())`, A, UA)
	c.ok(!is1(got), "A's owner verified a domain by writing it")
	got = e.try(t, viewerA, `INSERT INTO pqr.export (tenant_id, as_of, requested_by) VALUES ($1, current_date, $2)`, A, UAvw)
	c.ok(!is1(got), "a viewer asked for an export")
	got = e.try(t, analystA, `INSERT INTO pqr.export (tenant_id, as_of, requested_by) VALUES ($1, current_date, $2)`, A, UAan)
	c.ok(is1(got), "an analyst could not ask for an export: %s", got)
	got = e.try(t, ownerB, `UPDATE pqr.export SET state = 'ready'`)
	c.ok(none(got), "B's owner marked exports ready: %s", got)
	got = e.try(t, ownerA, `INSERT INTO pqr.endpoint_role VALUES ($1, $2, 'data', $3)`, A, e.ids["e_s3_pub"], UA)
	c.ok(!is1(got), "A confirmed the role of an endpoint it cannot see")
	got = e.try(t, ownerA, `INSERT INTO pqr.passkey (id, email, public_key, alg) VALUES ($1, 'owner@b.example', '\x00', -7)`, rnd(16))
	c.ok(!is1(got), "A's owner added a passkey for someone else")
	got = e.try(t, s2, `DELETE FROM pqr.passkey`)
	c.ok(got == "0", "S2 deleted %s passkeys", got)
	got = e.try(t, signer, `INSERT INTO pqr.v3_grade (pair_id, grader, rubric, grade) VALUES ($1, 'someone else', 1, 2)`, e.ids["v3"])
	c.ok(!is1(got), "the signer graded V3 as someone else")
}

// TestChallengeSpentOnce: twenty connections spend one challenge at the same
// moment; exactly one succeeds (Stage 4 plan, "Challenges").
func TestChallengeSpentOnce(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	v := rnd(32)
	if err := tenancy.Tx(ctx, e.app, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		_, err := tx.Exec(`SELECT pqr.challenge_issue($1, $2, 'SFTP.payroll.example', 'tls', interval '1 hour')`, v, S1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	won, wg := 0, sync.WaitGroup{}
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = tenancy.Tx(ctx, e.app, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
				var sup string
				if tx.QueryRow(`SELECT supplier_id::text FROM pqr.challenge_spend($1, 'sftp.payroll.example')`, v).Scan(&sup) == nil && sup == S1 {
					mu.Lock()
					won++
					mu.Unlock()
				}
				return nil
			})
		}()
	}
	wg.Wait()
	if won != 1 {
		t.Fatalf("%d of 20 concurrent spends succeeded", won)
	}
	// Wrong endpoint, expired and unknown challenges give nothing.
	w := rnd(32)
	_, err := e.su.Exec(`INSERT INTO pqr.challenge (value, supplier_id, endpoint, protocol, issued_by, issued_at, expires_at)
		VALUES ($1, $2, 'sftp.payroll.example', 'tls', 't', now() - interval '2 hours', now() - interval '1 hour')`, w, S1)
	if err != nil {
		t.Fatal(err)
	}
	fresh := rnd(32)
	_ = tenancy.Tx(ctx, e.app, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		_, err := tx.Exec(`SELECT pqr.challenge_issue($1, $2, 'sftp.payroll.example', 'tls', interval '1 hour')`, fresh, S1)
		return err
	})
	for _, c := range []struct {
		name     string
		value    []byte
		endpoint string
	}{{"expired", w, "sftp.payroll.example"}, {"unknown", rnd(32), "sftp.payroll.example"}, {"wrong endpoint", fresh, "api.payroll.example"}} {
		err := tenancy.Tx(ctx, e.app, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			var n int
			return tx.QueryRow(`SELECT count(*) FROM pqr.challenge_spend($1, $2)`, c.value, c.endpoint).Scan(&n)
		})
		var n int
		_ = e.su.QueryRow(`SELECT count(*) FROM pqr.challenge WHERE value = $1 AND used_at IS NOT NULL`, c.value).Scan(&n)
		if err != nil || n != 0 {
			t.Errorf("%s: spent (%d) %v", c.name, n, err)
		}
	}
}
