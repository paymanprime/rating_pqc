package tenancy_test

// The database tenancy suite (Stage 3 acceptance test U-01): every table in
// the pqr schema, every principal, reads and writes, the definer functions,
// sign-in, context and the audit chain. It runs as the real pqr_app and
// pqr_grader roles against a migrated database, so it sees what production
// sees. A Go port of the starter kit's test_tenancy.py, extended from eleven
// tables to all of them.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/store/storetest"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Fixed ids, so failures read well.
const (
	A  = "aaaaaaaa-0000-4000-8000-000000000001" // buyer tenant A
	B  = "bbbbbbbb-0000-4000-8000-000000000002" // buyer tenant B
	S1 = "51515151-0000-4000-8000-000000000001" // supplier on A's and B's lists
	S2 = "52525252-0000-4000-8000-000000000002" // on A's list only
	S3 = "53535353-0000-4000-8000-000000000003" // on B's list only

	UA   = "a0000000-0000-4000-8000-0000000000a1" // A's owner
	UAan = "a0000000-0000-4000-8000-0000000000a2"
	UAvw = "a0000000-0000-4000-8000-0000000000a3"
	UB   = "b0000000-0000-4000-8000-0000000000b1"
	US1  = "c1000000-0000-4000-8000-0000000000c1" // S1's contact
	US2  = "c2000000-0000-4000-8000-0000000000c2"
)

// Every table in the schema. The suite fails if one is added without a rule.
var tables = []string{"tenant", "tenant_flag", "supplier", "app_user", "signin_token", "session",
	"tenant_supplier", "endpoint", "data_flow", "endpoint_exclusion", "campaign", "campaign_item", "artefact",
	"answer", "contradiction", "release_grant", "grade_queue", "event", "target", "mon_job", "observation",
	"observation_state", "bucket", "rating_snapshot", "rating", "audit_log",
	// Stage 4
	"challenge", "handshake_evidence", "verification", "cmvp_certificate", "agent_run", "agent_proposal", "dispute",
	"dispute_log", "correction", "endpoint_role", "api_key", "webhook", "webhook_delivery", "export", "sso_connection",
	"tenant_domain", "passkey", "webauthn_challenge", "v3_pair", "v3_grade",
	// Stage 5
	"idp", "rating_preview", "obs_inbox", "tenant_move", "connector", "connector_vendor", "grading_week"}

func init() { tables = append(tables, tablesStage6...) }

type principal struct {
	label string
	db    string // "app" or "grader"
	p     tenancy.Principal
}

var principals = []principal{
	{"A-owner", "app", tenancy.Principal{Tenant: A, User: UA, Role: tenancy.Owner, Actor: "user:" + UA}},
	{"A-analyst", "app", tenancy.Principal{Tenant: A, User: UAan, Role: tenancy.Analyst, Actor: "user:" + UAan}},
	{"A-viewer", "app", tenancy.Principal{Tenant: A, User: UAvw, Role: tenancy.Viewer, Actor: "user:" + UAvw}},
	{"B-owner", "app", tenancy.Principal{Tenant: B, User: UB, Role: tenancy.Owner, Actor: "user:" + UB}},
	{"S1-contact", "app", tenancy.Principal{Supplier: S1, User: US1, Role: tenancy.Supplier, Actor: "user:" + US1}},
	{"S2-contact", "app", tenancy.Principal{Supplier: S2, User: US2, Role: tenancy.Supplier, Actor: "user:" + US2}},
	{"worker-A", "app", tenancy.ForTenant(A)},
	{"service", "app", tenancy.ServicePrincipal},
	{"no-context", "app", tenancy.Principal{}},
	{"signer", "grader", tenancy.Principal{}},
}

type env struct {
	su, app, grader *sql.DB
	ids             map[string]string
	endpoints       []ep
	targetHost      map[string]string
}

func setup(t *testing.T) *env {
	t.Helper()
	su := storetest.New(t)
	app, grader := storetest.Roles(t, su)
	e := &env{su: su, app: app, grader: grader, ids: map[string]string{}}
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, q)
		}
	}
	id := func(name string) string {
		var v string
		if err := su.QueryRow(`SELECT gen_random_uuid()::text`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		e.ids[name] = v
		return v
	}
	x(`INSERT INTO pqr.tenant (id, name) VALUES ($1, 'Bank A'), ($2, 'Insurer B')`, A, B)
	x(`INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) VALUES ($1, 'monitoring', true, 'test'),
		($2, 'monitoring', true, 'test'), ($1, 'ratings', true, 'test')`, A, B)
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'Payroll', 'payroll.example'), ($2, 'Ledger', 'ledger.example'),
		($3, 'Mailer', 'mailer.example')`, S1, S2, S3)
	x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ($1, $3, 1), ($1, $4, 2), ($2, $3, 1), ($2, $5, 3)`, A, B, S1, S2, S3)
	x(`INSERT INTO pqr.app_user (id, email, tenant_id, role) VALUES ($1, 'owner@a.example', $5, 'owner'),
		($2, 'analyst@a.example', $5, 'analyst'), ($3, 'viewer@a.example', $5, 'viewer'), ($4, 'owner@b.example', $6, 'owner')`,
		UA, UAan, UAvw, UB, A, B)
	x(`INSERT INTO pqr.app_user (id, email, supplier_id, role) VALUES ($1, 'it@payroll.example', $3, 'supplier'),
		($2, 'it@ledger.example', $4, 'supplier')`, US1, US2, S1, S2)
	for _, ep := range []struct{ name, sup, ten, host string }{
		{"e_s1_pub1", S1, "", "api.payroll.example"}, {"e_s1_pub2", S1, "", "www.payroll.example"},
		{"e_s2_pub", S2, "", "api.ledger.example"}, {"e_s3_pub", S3, "", "mx.mailer.example"},
		{"e_s1_declA", S1, A, "sftp.payroll.example"}, {"e_s1_declB", S1, B, "files.payroll.example"},
	} {
		src, attr := "discovered", "own"
		if ep.ten != "" {
			src, attr = "buyer", "declared"
		}
		x(`INSERT INTO pqr.endpoint (id, supplier_id, tenant_id, host, port, protocol, source, attribution)
			VALUES ($1, $2, NULLIF($3, '')::uuid, $4, 443, 'tls', $5, $6)`, id(ep.name), ep.sup, ep.ten, ep.host, src, attr)
	}
	x(`INSERT INTO pqr.data_flow VALUES ($1, $2, 7)`, A, e.ids["e_s1_declA"])
	x(`INSERT INTO pqr.endpoint_exclusion (tenant_id, endpoint_id, reason, excluded_by) VALUES ($1, $2, 'marketing site', $3)`,
		A, e.ids["e_s1_pub2"], UA)
	x(`INSERT INTO pqr.campaign (id, tenant_id, supplier_id, tier, from_name, contact_email, send_at, due_at, created_by, sent_at, message_id)
		VALUES ($1, $3, $5, 1, 'Bank A', 'it@payroll.example', now(), now() + interval '30 days', $6, now(), 'msg-1'),
		       ($2, $4, $7, 3, 'Insurer B', 'it@mailer.example', now() + interval '1 day', now() + interval '31 days', $8, NULL, NULL)`,
		id("c_A_S1"), id("c_B_S3"), A, B, S1, UA, S3, UB)
	x(`INSERT INTO pqr.campaign_item VALUES ($1, $3, $5, 'L1'), ($1, $3, $5, 'T3'), ($2, $4, $6, 'L1')`,
		e.ids["c_A_S1"], e.ids["c_B_S3"], A, B, S1, S3)
	for _, f := range []struct{ name, sup string }{{"f_s1_granted", S1}, {"f_s1_private", S1}, {"f_s3", S3}} {
		x(`INSERT INTO pqr.artefact (id, supplier_id, filename, state) VALUES ($1, $2, 'x.pdf', 'converted')`, id(f.name), f.sup)
	}
	for i, a := range []struct{ sup, status string }{{S1, "submitted"}, {S1, "submitted"}, {S1, "draft"}, {S3, "submitted"}} {
		x(`INSERT INTO pqr.answer (id, supplier_id, question_id, status, artefact_id) VALUES ($1, $2, $3, $4, NULL)`,
			id(fmt.Sprintf("q%d", i)), a.sup, fmt.Sprintf("Q%d", i), a.status)
	}
	x(`INSERT INTO pqr.contradiction (supplier_id, answer_id, question_id, observed, claimed) VALUES ($1, $2, 'Q0', 'X25519', 'hybrid')`,
		S1, e.ids["q0"])
	x(`INSERT INTO pqr.release_grant (id, supplier_id, tenant_id, artefact_id) VALUES ($1, $3, $4, NULL), ($2, $3, $4, $5)`,
		id("g_ans"), id("g_art"), S1, A, e.ids["f_s1_granted"])
	x(`INSERT INTO pqr.release_grant (id, supplier_id, tenant_id, artefact_id, revoked_at) VALUES ($1, $2, $3, NULL, now())`,
		id("g_revoked"), S1, B)
	x(`INSERT INTO pqr.grade_queue (id, supplier_id, answer_id, artefact_id, question_id) VALUES ($1, $2, $3, $4, 'Q0')`,
		id("gq"), S1, e.ids["q0"], e.ids["f_s1_granted"])
	for _, r := range []struct{ name, ten, sup string }{{"r_A_S1", A, S1}, {"r_A_S2", A, S2}, {"r_B_S1", B, S1}, {"r_B_S3", B, S3}} {
		snap := "snap-" + r.name
		x(`INSERT INTO pqr.rating_snapshot (id, tenant_id, supplier_id, body, sha256) VALUES ($1, $2, $3, '{}', 'h')`, snap, r.ten, r.sup)
		x(`INSERT INTO pqr.rating (id, tenant_id, supplier_id, score, lo, hi, band, coverage, covered, applicable, s, neff, bits,
			method, profile, profile_hash, snapshot, triage_class, priority, as_of)
			VALUES ($1, $2, $3, 37.7, 32.1, 40.9, 'E', 0.87, 27, 31, '[]', 4.15, 'b', '0.9.0', 'cnsa-aligned@0.9.0', 'h', $4, 'T0', 0.6, now())`,
			id(r.name), r.ten, r.sup, snap)
	}
	for _, h := range []string{"api.payroll.example", "api.ledger.example", "mx.mailer.example", "sftp.payroll.example", "files.payroll.example"} {
		x(`INSERT INTO pqr.target (host, port, protocol) VALUES ($1, 443, 'tls')`, h)
	}
	x(`INSERT INTO pqr.mon_job (target_id, day, probe, region, at, conns) SELECT id, current_date, 'P1a', 'us-east-1', now(), 1 FROM pqr.target`)
	x(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome, class) SELECT id, 'us-east-1', 'P1a', now(), 'ok', 'hybrid' FROM pqr.target`)
	x(`INSERT INTO pqr.observation_state (target_id, class) SELECT id, 'hybrid' FROM pqr.target`)
	x(`INSERT INTO pqr.bucket VALUES ('vhost:x', 1, now())`)
	x(`INSERT INTO pqr.signin_token (hash, email, browser_hash, expires_at) VALUES ('\x01', 'owner@a.example', '\x02', now() + interval '15 minutes')`)
	x(`INSERT INTO pqr.session (hash, email, user_id) VALUES ('\x03', 'owner@a.example', $1)`, UA)
	seedStage4(t, e, x, id)
	seedStage5(t, e, x, id)
	seedStage6(t, e, x, id)
	return e
}

// tx opens a transaction as a principal. A zero principal sets no context.
func (e *env) tx(t *testing.T, pr principal) *sql.Tx {
	t.Helper()
	db := e.app
	if pr.db == "grader" {
		db = e.grader
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if pr.p != (tenancy.Principal{}) {
		if err := tenancy.Set(context.Background(), tx, pr.p); err != nil {
			t.Fatal(err)
		}
	}
	return tx
}

type row map[string]string

// rows reads a whole table, or returns nil if the role may not read it. A
// savepoint keeps the transaction usable after a refusal.
func rows(t *testing.T, tx *sql.Tx, table string) []row {
	t.Helper()
	if _, err := tx.Exec(`SAVEPOINT r`); err != nil {
		t.Fatal(err)
	}
	sel := "*"
	if c, ok := readColumns[table]; ok {
		sel = c
	}
	rs, err := tx.Query(`SELECT ` + sel + ` FROM pqr.` + table)
	if err != nil {
		if denied(err) {
			tx.Exec(`ROLLBACK TO SAVEPOINT r`) //nolint:errcheck
			return nil
		}
		t.Fatalf("%s: %v", table, err)
	}
	defer rs.Close()
	cols, _ := rs.Columns()
	out := []row{}
	for rs.Next() {
		vals := make([]sql.NullString, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rs.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		r := row{}
		for i, c := range cols {
			if vals[i].Valid {
				r[c] = vals[i].String
			}
		}
		out = append(out, r)
	}
	if err := rs.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func denied(err error) bool {
	var pe *pq.Error
	return errors.As(err, &pe) && (pe.Code == "42501" || pe.Code == "P0001")
}

// allowed is the read rule for one principal, table and row: Table "Who reads
// what" of the Stage 3 plan, extended to every table.
func (e *env) allowed(pr principal, table string, r row) bool {
	p := pr.p
	buyer := p.Tenant != "" && p.Supplier == "" // a tenant's user or the worker for it
	person := buyer && p.Role != tenancy.System
	contact := p.Role == tenancy.Supplier
	service := p.Role == tenancy.Service
	signer := pr.db == "grader"
	lists := map[string][]string{A: {S1, S2}, B: {S1, S3}}
	onList := func(sup string) bool {
		for _, s := range lists[p.Tenant] {
			if s == sup {
				return true
			}
		}
		return false
	}
	// Which suppliers released answers to which tenant (live grants only).
	answersTo := map[string]string{S1: A}
	epVisible := func(host string) bool {
		for _, ep := range e.endpoints {
			if ep.host != host {
				continue
			}
			if service || (buyer && (ep.tenant == p.Tenant || (ep.tenant == "" && onList(ep.sup)))) ||
				(contact && ep.tenant == "" && ep.sup == p.Supplier) {
				return true
			}
		}
		return false
	}
	switch table {
	case "tenant":
		return buyer && r["id"] == p.Tenant
	case "tenant_flag", "tenant_supplier", "data_flow", "endpoint_exclusion", "rating_snapshot":
		return buyer && r["tenant_id"] == p.Tenant
	case "supplier":
		return (contact && r["id"] == p.Supplier) || (buyer && onList(r["id"])) || service
	case "app_user":
		return (person && r["tenant_id"] == p.Tenant) || (contact && r["supplier_id"] == p.Supplier)
	case "signin_token", "session", "mon_job", "bucket":
		return service && (table == "mon_job" || table == "bucket")
	case "endpoint":
		return service || (buyer && (r["tenant_id"] == p.Tenant || (r["tenant_id"] == "" && onList(r["supplier_id"])))) ||
			(contact && r["tenant_id"] == "" && r["supplier_id"] == p.Supplier)
	case "campaign", "campaign_item":
		sent := true
		if table == "campaign" {
			sent = r["sent_at"] != ""
		} else {
			sent = r["campaign_id"] == e.ids["c_A_S1"]
		}
		return (buyer && r["tenant_id"] == p.Tenant) || (contact && r["supplier_id"] == p.Supplier && sent)
	case "artefact":
		return service || (contact && r["supplier_id"] == p.Supplier) ||
			(buyer && p.Tenant == A && r["id"] == e.ids["f_s1_granted"]) ||
			(signer && r["id"] == e.ids["f_s1_granted"])
	case "answer":
		return service || (contact && r["supplier_id"] == p.Supplier) || // the service: the E3 verifiers (Stage 4)
			(buyer && answersTo[r["supplier_id"]] == p.Tenant && r["status"] == "submitted") ||
			(signer && r["id"] == e.ids["q0"])
	case "contradiction", "grade_queue":
		return (contact && r["supplier_id"] == p.Supplier) || (buyer && answersTo[r["supplier_id"]] == p.Tenant) || signer
	case "release_grant":
		return (contact && r["supplier_id"] == p.Supplier) || (buyer && r["tenant_id"] == p.Tenant && r["revoked_at"] == "")
	case "event":
		return p.Role != ""
	case "target":
		return epVisible(r["host"])
	case "observation", "observation_state":
		return epVisible(e.targetHost[r["target_id"]])
	case "rating":
		contacted := map[string]bool{A + S1: true} // A sent S1 a campaign; B's to S3 is unsent
		return (buyer && r["tenant_id"] == p.Tenant) || (contact && r["supplier_id"] == p.Supplier && contacted[r["tenant_id"]+p.Supplier])
	case "audit_log":
		return (p.Role == tenancy.Owner && r["tenant_id"] == p.Tenant) || (contact && r["supplier_id"] == p.Supplier)
	}
	return e.allowedStage4(pr, table, r, onList, answersTo)
}

type ep struct{ host, sup, tenant string }

// checker counts checks and collects violations, so a planted weakness can be
// shown to be caught by the same code that runs in TestReads and TestWrites.
type checker struct {
	checks int
	bad    []string
}

func (c *checker) ok(cond bool, format string, args ...any) {
	c.checks++
	if !cond {
		c.bad = append(c.bad, fmt.Sprintf(format, args...))
	}
}

func (c *checker) report(t *testing.T, what string) {
	t.Helper()
	for _, b := range c.bad {
		t.Error(b)
	}
	t.Logf("%s: %d checks", what, c.checks)
}

// endpoints and targetHost mirror the seed, for the read rules.
func (e *env) loadMirror(t *testing.T) {
	rs, err := e.su.Query(`SELECT host, supplier_id::text, coalesce(tenant_id::text, '') FROM pqr.endpoint`)
	if err != nil {
		t.Fatal(err)
	}
	for rs.Next() {
		var x ep
		rs.Scan(&x.host, &x.sup, &x.tenant) //nolint:errcheck
		e.endpoints = append(e.endpoints, x)
	}
	rs.Close()
	e.targetHost = map[string]string{}
	rs, err = e.su.Query(`SELECT id::text, host FROM pqr.target`)
	if err != nil {
		t.Fatal(err)
	}
	for rs.Next() {
		var id, h string
		rs.Scan(&id, &h) //nolint:errcheck
		e.targetHost[id] = h
	}
	rs.Close()
}

func TestEveryTableIsForcedAndListed(t *testing.T) {
	e := setup(t)
	rs, err := e.su.Query(`SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'pqr' AND c.relkind = 'r' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	var got []string
	for rs.Next() {
		var name string
		var rls, force bool
		rs.Scan(&name, &rls, &force) //nolint:errcheck
		if !rls || !force {
			t.Errorf("pqr.%s: row security enabled %v, forced %v", name, rls, force)
		}
		got = append(got, name)
	}
	want := append([]string(nil), tables...)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("tables %v, the suite covers %v", got, want)
	}
	// The application's role owns nothing, is not a superuser and cannot bypass row security.
	for _, r := range []string{"pqr_app", "pqr_grader"} {
		var super, bypass bool
		var owns int
		e.su.QueryRow(`SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = $1`, r).Scan(&super, &bypass)                   //nolint:errcheck
		e.su.QueryRow(`SELECT count(*) FROM pg_class c JOIN pg_roles o ON o.oid = c.relowner WHERE o.rolname = $1`, r).Scan(&owns) //nolint:errcheck
		if super || bypass || owns != 0 {
			t.Errorf("%s: superuser %v, bypassrls %v, owns %d relations", r, super, bypass, owns)
		}
	}
}

func TestReads(t *testing.T) {
	e := setup(t)
	c := e.checkReads(t)
	c.report(t, "reads")
}

func (e *env) checkReads(t *testing.T) *checker {
	e.loadMirror(t)
	c := &checker{}
	seen := map[string]int{}
	for _, pr := range principals {
		tx := e.tx(t, pr)
		for _, table := range tables {
			rs := rows(t, tx, table)
			if rs == nil {
				seen[pr.label+"/"+table] = -1
				c.ok(pr.db == "grader" || map[string]bool{"signin_token": true, "session": true, "webauthn_challenge": true, "tenant_move": true,
					"platform_key": true, "platform_usage": true, "platform_usage_batch": true}[table],
					"%s: refused on %s", pr.label, table)
				continue
			}
			seen[pr.label+"/"+table] = len(rs)
			for _, r := range rs {
				c.ok(e.allowed(pr, table, r), "%s sees a row of %s it should not: %v", pr.label, table, r)
			}
		}
		tx.Rollback() //nolint:errcheck
	}
	// Positive counts, so the suite cannot pass by seeing nothing.
	want := map[string]int{
		"A-owner/tenant": 1, "A-owner/tenant_flag": 2, "A-owner/supplier": 2, "A-owner/app_user": 3,
		"A-owner/tenant_supplier": 2, "A-owner/endpoint": 4, "A-owner/data_flow": 1, "A-owner/endpoint_exclusion": 1,
		"A-owner/campaign": 1, "A-owner/campaign_item": 2, "A-owner/artefact": 1, "A-owner/answer": 2,
		"A-owner/contradiction": 1, "A-owner/release_grant": 2, "A-owner/grade_queue": 1, "A-owner/event": 1,
		"A-owner/target": 3, "A-owner/observation": 3, "A-owner/observation_state": 3, "A-owner/rating": 2,
		"A-owner/rating_snapshot": 2, "A-viewer/rating": 2, "A-viewer/app_user": 3, "A-viewer/audit_log": 0,
		"worker-A/app_user": 0, "worker-A/endpoint": 4,
		"B-owner/answer": 0, "B-owner/release_grant": 0, "B-owner/endpoint": 4, "B-owner/supplier": 2,
		"S1-contact/supplier": 1, "S1-contact/answer": 3, "S1-contact/artefact": 2, "S1-contact/endpoint": 2,
		"S1-contact/rating": 1, "S1-contact/campaign": 1, "S1-contact/campaign_item": 2, "S1-contact/release_grant": 3,
		"S1-contact/app_user": 1, "S1-contact/grade_queue": 1, "S1-contact/target": 1, "S1-contact/tenant_supplier": 0,
		"S2-contact/rating": 0, "S2-contact/campaign": 0,
		"service/target": 5, "service/mon_job": 5, "service/bucket": 1, "service/endpoint": 6, "service/supplier": 3,
		"service/tenant": 0, "service/campaign": 0, "service/answer": 4, "service/rating": 0,
		"signer/grade_queue": 1, "signer/artefact": 1, "signer/answer": 1, "signer/contradiction": 1,
		"signer/tenant": -1, "signer/rating": -1, "signer/campaign": -1, "signer/audit_log": -1,
	}
	for k, v := range wantStage4 {
		want[k] = v
	}
	for k, v := range wantStage5 {
		want[k] = v
	}
	for k, v := range wantStage6 {
		want[k] = v
	}
	for k, v := range want {
		c.ok(seen[k] == v, "%s: %d rows, want %d (-1: refused)", k, seen[k], v)
	}
	for _, table := range tables {
		c.ok(seen["no-context/"+table] <= 0, "a session with no context sees %d rows of %s", seen["no-context/"+table], table)
	}
	return c
}

// try runs one statement as a principal in its own transaction and reports
// rows affected, "denied", or "error:<code>".
func (e *env) try(t *testing.T, pr principal, q string, args ...any) string {
	t.Helper()
	tx := e.tx(t, pr)
	defer tx.Rollback() //nolint:errcheck
	res, err := tx.Exec(q, args...)
	if err != nil {
		if denied(err) {
			return "denied"
		}
		var pe *pq.Error
		if errors.As(err, &pe) {
			return "error:" + string(pe.Code)
		}
		return "error:" + err.Error()
	}
	n, _ := res.RowsAffected()
	return fmt.Sprint(n)
}

func TestWrites(t *testing.T) {
	e := setup(t)
	c := e.checkWrites(t)
	c.report(t, "writes")
}

func (e *env) checkWrites(t *testing.T) *checker {
	c := &checker{}
	for _, pr := range principals {
		if pr.db == "grader" {
			continue
		}
		otherT, otherS := B, S2
		if pr.p.Tenant == B {
			otherT = A
		}
		if pr.p.Supplier == S2 {
			otherS = S1
		}
		// Writing into another tenant or supplier never succeeds.
		for _, w := range []struct {
			q    string
			args []any
		}{
			{`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ($1, $2, 1)`, []any{otherT, S2}},
			{`INSERT INTO pqr.endpoint (supplier_id, tenant_id, host, port, protocol, source, attribution) VALUES ($1, $2, 'x', 443, 'tls', 'buyer', 'declared')`, []any{S1, otherT}},
			{`INSERT INTO pqr.data_flow VALUES ($1, $2, 3)`, []any{otherT, e.ids["e_s1_pub1"]}},
			{`INSERT INTO pqr.campaign (tenant_id, supplier_id, tier, from_name, contact_email, send_at, due_at, created_by) VALUES ($1, $2, 1, 'X', 'x@y.example', now(), now(), $3)`, []any{otherT, S1, UA}},
			{`INSERT INTO pqr.rating_snapshot (id, tenant_id, supplier_id, body, sha256) VALUES ('x', $1, $2, '{}', 'h')`, []any{otherT, S1}},
			{`INSERT INTO pqr.artefact (supplier_id, filename) VALUES ($1, 'x.pdf')`, []any{otherS}},
			{`INSERT INTO pqr.answer (supplier_id, question_id) VALUES ($1, 'QX')`, []any{otherS}},
			{`INSERT INTO pqr.release_grant (supplier_id, tenant_id) VALUES ($1, $2)`, []any{otherS, otherT}},
			{`INSERT INTO pqr.audit_log (tenant_id, actor, action, object, prev, hash) VALUES ($1, 'x', 'y', 'z', '', '')`, []any{otherT}},
			// Stage 6: the per-tenant chain, and the platform chain under another supplier.
			{`INSERT INTO audit.log (tenant_id, actor, action, object) VALUES ($1, 'x', 'y', 'z')`, []any{otherT}},
			{`INSERT INTO audit.log (tenant_id, supplier_id, actor, action, object) VALUES ('00000000-0000-0000-0000-000000000000', $1, 'x', 'y', 'z')`, []any{otherS}},
			{`INSERT INTO pqr.app_user (email, tenant_id, role) VALUES ('new@x.example', $1, 'owner')`, []any{otherT}},
		} {
			got := e.try(t, pr, w.q, w.args...)
			c.ok(got != "1", "%s: %s succeeded", pr.label, strings.SplitN(w.q, "(", 2)[0])
		}
		// Bulk updates and deletes touch only the principal's own rows.
		for _, tc := range [][2]string{{"tenant_supplier", "tenant_id"}, {"endpoint", "tenant_id"}, {"campaign", "tenant_id"}, {"data_flow", "tenant_id"}} {
			got := e.try(t, pr, fmt.Sprintf(`UPDATE pqr.%s SET %s = $1`, tc[0], tc[1]), otherT)
			c.ok(got == "0" || got == "denied" || strings.HasPrefix(got, "error"), "%s: moved %s rows of %s to another tenant", pr.label, got, tc[0])
			got = e.try(t, pr, fmt.Sprintf(`DELETE FROM pqr.%s WHERE %s = $1`, tc[0], tc[1]), otherT)
			c.ok(got == "0" || got == "denied", "%s: deleted %s rows of another tenant's %s", pr.label, got, tc[0])
		}
		for _, table := range []string{"artefact", "answer", "release_grant"} {
			got := e.try(t, pr, `DELETE FROM pqr.`+table+` WHERE supplier_id = $1`, otherS)
			c.ok(got == "0" || got == "denied", "%s: deleted %s rows of another supplier's %s", pr.label, got, table)
		}
		role := pr.p.Role
		// Viewers, supplier contacts, the service and no context write nothing on the buyer side.
		if role == tenancy.Viewer || role == tenancy.Supplier || role == tenancy.Service || role == "" {
			tenant := pr.p.Tenant
			if tenant == "" {
				tenant = A
			}
			got := e.try(t, pr, `INSERT INTO pqr.campaign (tenant_id, supplier_id, tier, from_name, contact_email, send_at, due_at, created_by) VALUES ($1, $2, 1, 'X', 'x@y.example', now(), now(), $3)`, tenant, S1, UA)
			c.ok(got != "1", "%s: created a campaign", pr.label)
			got = e.try(t, pr, `SELECT pqr.supplier_ensure('new.example', 'New')`)
			c.ok(got != "1", "%s: created a supplier", pr.label)
			got = e.try(t, pr, `DELETE FROM pqr.data_flow`)
			c.ok(got == "0" || got == "denied", "%s: deleted %s data flows", pr.label, got)
			got = e.try(t, pr, `UPDATE pqr.tenant_supplier SET tier = 4`)
			c.ok(got == "0" || got == "denied", "%s: changed %s tiers", pr.label, got)
		}
		// Only the worker, for its own tenant, writes ratings.
		if role != tenancy.System {
			got := e.try(t, pr, `INSERT INTO pqr.rating (tenant_id, supplier_id, score, lo, hi, band, coverage, covered, applicable, s, neff, bits, method, profile, profile_hash, snapshot, triage_class, priority, as_of) VALUES ($1, $2, 1, 1, 1, 'E', 0, 0, 0, '[]', 0, 'b', 'm', 'p', 'h', $3, 'T4', 0, now())`, A, S1, "snap-r_A_S1")
			c.ok(got != "1", "%s: wrote a rating", pr.label)
		}
		// Only an owner manages users.
		if role != tenancy.Owner {
			got := e.try(t, pr, `UPDATE pqr.app_user SET role = 'owner'`)
			c.ok(got == "0" || got == "denied", "%s: changed %s users' roles", pr.label, got)
		}
		// The audit log is append-only for everyone.
		for _, q := range []string{`UPDATE pqr.audit_log SET action = 'x'`, `DELETE FROM pqr.audit_log`, `TRUNCATE pqr.audit_log`,
			`UPDATE audit.log SET action = 'x'`, `DELETE FROM audit.log`, `TRUNCATE audit.log`, `UPDATE audit.head SET seq = 0`,
			`INSERT INTO audit.checkpoint (tenant_id, seq, hash, signed_at, alg, key_id, sig) VALUES (gen_random_uuid(), 1, '\x00', now(), 'Ed25519', 'k', '\x00')`} {
			got := e.try(t, pr, q)
			c.ok(got == "denied", "%s: %q gave %s", pr.label, q, got)
		}
		// Monitoring tables are the service's alone.
		if role != tenancy.Service {
			for _, q := range []string{`DELETE FROM pqr.observation`, `UPDATE pqr.observation_state SET class = 'x'`, `DELETE FROM pqr.bucket`} {
				got := e.try(t, pr, q)
				c.ok(got == "0" || got == "denied", "%s: %q touched %s rows", pr.label, q, got)
			}
		}
	}
	s1 := principals[4]
	// A supplier records an upload but never sets its conversion result, and
	// never resolves its own contradiction.
	got := e.try(t, s1, `UPDATE pqr.artefact SET state = 'converted', pages = 3 WHERE supplier_id = $1`, S1)
	c.ok(got == "0" || got == "denied" || strings.HasPrefix(got, "error"), "S1 marked %s artefacts converted", got)
	got = e.try(t, s1, `INSERT INTO pqr.artefact (supplier_id, filename, state, pages) VALUES ($1, 'y.pdf', 'converted', 4)`, S1)
	c.ok(got != "1", "S1 inserted a converted artefact")
	got = e.try(t, s1, `INSERT INTO pqr.artefact (supplier_id, filename) VALUES ($1, 'y.pdf')`, S1)
	c.ok(got == "1", "S1 could not record an upload: %s", got)
	got = e.try(t, s1, `UPDATE pqr.contradiction SET resolved_at = now()`)
	c.ok(got == "denied", "S1 resolving its contradiction gave %s", got)
	got = e.try(t, s1, `INSERT INTO pqr.grade_queue (supplier_id, answer_id, question_id, grade) VALUES ($1, $2, 'Q1', 2)`, S1, e.ids["q1"])
	c.ok(got != "1", "S1 graded its own answer")
	got = e.try(t, s1, `INSERT INTO pqr.grade_queue (supplier_id, answer_id, question_id) VALUES ($1, $2, 'Q1')`, S1, e.ids["q1"])
	c.ok(got == "1", "S1 could not queue its answer: %s", got)
	// A buyer can read a grant but never write one.
	got = e.try(t, principals[0], `UPDATE pqr.release_grant SET revoked_at = NULL`)
	c.ok(got == "0" || got == "denied", "A-owner changed %s grants", got)
	// The signer cannot touch tenant data, even with a tenant set.
	signerAsA := principal{"signer", "grader", tenancy.Principal{Tenant: A, Role: tenancy.Owner, Actor: "x"}}
	tx := e.tx(t, signerAsA)
	for _, table := range []string{"tenant", "tenant_supplier", "rating", "campaign", "release_grant", "audit_log", "endpoint", "app_user"} {
		c.ok(rows(t, tx, table) == nil, "the signer can read %s", table)
	}
	tx.Rollback() //nolint:errcheck
	got = e.try(t, principals[9], `UPDATE pqr.grade_queue SET rubric = 1, grade = 2, graded_by = 'C', graded_at = now(), state = 'graded'`)
	c.ok(got == "1", "the signer could not grade: %s", got)
	got = e.try(t, principals[9], `UPDATE pqr.answer SET body = 'x'`)
	c.ok(got == "denied", "the signer changed answers: %s", got)
	e.checkWritesStage4(t, c)
	e.checkWritesStage5(t, c)
	e.checkWritesStage6(t, c)
	return c
}

func TestSupplierEnsureRevealsNothing(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	b := tenancy.Principal{Tenant: B, User: UB, Role: tenancy.Owner, Actor: "user:" + UB}
	err := tenancy.Tx(ctx, e.app, b, func(tx *sql.Tx) error {
		var sid string
		if err := tx.QueryRow(`SELECT pqr.supplier_ensure('LEDGER.example', 'Ledger')`).Scan(&sid); err != nil {
			return err
		}
		if sid != S2 {
			t.Errorf("supplier_ensure gave %s for an existing domain, want %s", sid, S2)
		}
		var n int
		tx.QueryRow(`SELECT count(*) FROM pqr.supplier WHERE id = $1`, sid).Scan(&n) //nolint:errcheck
		if n != 0 {
			t.Error("B sees S2 before adding it")
		}
		if _, err := tx.Exec(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ($1, $2, 2)`, B, sid); err != nil {
			return err
		}
		tx.QueryRow(`SELECT count(*) FROM pqr.supplier WHERE id = $1`, sid).Scan(&n) //nolint:errcheck
		if n != 1 {
			t.Error("B cannot see S2 after adding it")
		}
		// A contact can be made only for a supplier on the caller's list.
		var uid string
		if err := tx.QueryRow(`SELECT pqr.supplier_contact_ensure($1, 'Sec@Ledger.example')`, S2).Scan(&uid); err != nil || uid == "" {
			t.Errorf("contact for a listed supplier: %v", err)
		}
		return errors.New("roll back")
	})
	if err == nil || err.Error() != "roll back" {
		t.Fatal(err)
	}
	if got := e.try(t, principals[3], `SELECT pqr.supplier_contact_ensure($1, 'x@ledger.example')`, S2); got != "denied" {
		t.Errorf("a contact for a supplier B does not monitor: %s", got)
	}
}

func TestContextIsTransactionLocal(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	conn, err := e.app.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tx, _ := conn.BeginTx(ctx, nil)
	if err := tenancy.Set(ctx, tx, principals[0].p); err != nil {
		t.Fatal(err)
	}
	var n int
	tx.QueryRow(`SELECT count(*) FROM pqr.tenant_supplier`).Scan(&n) //nolint:errcheck
	if n != 2 {
		t.Fatalf("context not applied: %d rows", n)
	}
	tx.Commit() //nolint:errcheck
	// The same pooled connection, the next request.
	conn.QueryRowContext(ctx, `SELECT count(*) FROM pqr.tenant_supplier`).Scan(&n) //nolint:errcheck
	if n != 0 {
		t.Fatalf("context survived the transaction: %d rows", n)
	}
	// Malformed principals are refused before they reach the database.
	for _, p := range []tenancy.Principal{
		{Tenant: A, Supplier: S1, Role: tenancy.Owner, Actor: "x"},
		{Supplier: S1, Role: tenancy.Owner, Actor: "x"},
		{Tenant: A, Role: tenancy.Supplier, Actor: "x"},
		{Tenant: A, Role: tenancy.Service, Actor: "x"},
		{Tenant: "'; DROP TABLE x; --", Role: tenancy.Owner, Actor: "x"},
		{Tenant: A, Role: "admin", Actor: "x"},
		{Tenant: A, Role: tenancy.Owner},
	} {
		if p.Validate() == nil {
			t.Errorf("principal %+v accepted", p)
		}
	}
}

func TestAuditChain(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	for _, pr := range []principal{principals[0], principals[4], principals[1], principals[3]} {
		if err := tenancy.Tx(ctx, e.app, pr.p, func(tx *sql.Tx) error {
			return tenancy.Audit(ctx, tx, pr.p, "grant", "x", "detail")
		}); err != nil {
			t.Fatal(err)
		}
	}
	// The signer appends to the platform chain, under the supplier.
	if _, err := e.grader.Exec(`INSERT INTO audit.log (tenant_id, supplier_id, actor, action, object) VALUES ($1, $2, 'signer:C', 'grade', 'Q0')`,
		tenancy.PlatformChain, S1); err != nil {
		t.Fatal(err)
	}
	// Stage 3's log is closed, for the application and the signer.
	if _, err := e.grader.Exec(`INSERT INTO pqr.audit_log (supplier_id, actor, action, object, prev, hash) VALUES ($1, 'signer:C', 'grade', 'Q0', '', '')`, S1); err == nil {
		t.Error("the signer wrote to the closed Stage 3 log")
	}
	verify := func(chain string) (int64, sql.NullInt64) {
		var n int64
		var bad sql.NullInt64
		if err := e.su.QueryRow(`SELECT records, first_bad FROM audit.verify($1)`, chain).Scan(&n, &bad); err != nil {
			t.Fatal(err)
		}
		return n, bad
	}
	// One chain per tenant: A's two records are 1 and 2 whatever B wrote.
	if _, err := e.su.Exec(`SET TIME ZONE 'Asia/Kolkata'`); err != nil {
		t.Fatal(err)
	}
	for chain, want := range map[string]int64{A: 2, B: 1} {
		if n, bad := verify(chain); n != want || bad.Valid {
			t.Fatalf("chain %s: %d records, first bad %v", chain, n, bad)
		}
	}
	// An edit, even by the superuser with the triggers off, is caught at the edited row.
	for _, q := range []string{`ALTER TABLE audit.log DISABLE TRIGGER USER`, `UPDATE audit.log SET action = 'revoke' WHERE tenant_id = '` + A + `' AND seq = 2`,
		`ALTER TABLE audit.log ENABLE TRIGGER USER`} {
		if _, err := e.su.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, bad := verify(A); !bad.Valid || bad.Int64 != 2 {
		t.Fatalf("tampering with A's record 2 reported at %v", bad)
	}
	// A buyer's owner reads its tenant's records; the supplier its own; the viewer none.
	count := func(pr principal) int {
		var n int
		tenancy.Tx(ctx, e.app, pr.p, func(tx *sql.Tx) error { //nolint:errcheck
			return tx.QueryRow(`SELECT count(*) FROM audit.log`).Scan(&n)
		})
		return n
	}
	if n := count(principals[0]); n != 2 {
		t.Errorf("A's owner sees %d records, want 2", n)
	}
	if n := count(principals[2]); n != 0 {
		t.Errorf("A's viewer sees %d records", n)
	}
	if n := count(principals[4]); n != 2 { // its own and the signer's grade
		t.Errorf("S1's contact sees %d records, want 2", n)
	}
}

func h(s string) []byte { b := sha256.Sum256([]byte(s)); return b[:] }

func TestSignIn(t *testing.T) {
	e := setup(t)
	call := func(q string, args ...any) *sql.Row { return e.app.QueryRow(q, args...) }
	var ok bool
	// An unknown address gets the same answer shape and no token.
	if err := call(`SELECT pqr.signin_request('nobody@a.example', $1, $2)`, h("t0"), h("b")).Scan(&ok); err != nil || ok {
		t.Fatalf("unknown address: %v %v", ok, err)
	}
	if err := call(`SELECT pqr.signin_request('Owner@A.example', $1, $2)`, h("t1"), h("b")).Scan(&ok); err != nil || !ok {
		t.Fatalf("known address: %v %v", ok, err)
	}
	consume := func(tok, browser, sess string) sql.NullString {
		var uid sql.NullString
		if err := call(`SELECT pqr.signin_consume($1, $2, $3)::text`, h(tok), h(browser), h(sess)).Scan(&uid); err != nil {
			t.Fatal(err)
		}
		return uid
	}
	if uid := consume("t1", "another browser", "s0"); uid.Valid {
		t.Fatal("a link opened in another browser signed in")
	}
	if uid := consume("t1", "b", "s1"); uid.String != UA {
		t.Fatalf("sign-in gave %v, want %s", uid, UA)
	}
	if uid := consume("t1", "b", "s2"); uid.Valid {
		t.Fatal("a link was used twice")
	}
	call(`SELECT pqr.signin_request('owner@a.example', $1, $2)`, h("t2"), h("b")).Scan(&ok)                    //nolint:errcheck
	e.su.Exec(`UPDATE pqr.signin_token SET expires_at = now() - interval '1 second' WHERE hash = $1`, h("t2")) //nolint:errcheck
	if uid := consume("t2", "b", "s3"); uid.Valid {
		t.Fatal("an expired link signed in")
	}
	principal := func(sess string) (string, string) {
		var uid, role sql.NullString
		call(`SELECT user_id::text, role FROM pqr.session_principal($1)`, h(sess)).Scan(&uid, &role) //nolint:errcheck
		return uid.String, role.String
	}
	if uid, role := principal("s1"); uid != UA || role != "owner" {
		t.Fatalf("session principal %s %s", uid, role)
	}
	// Idle for 12 hours, or 7 days old: gone.
	e.su.Exec(`UPDATE pqr.session SET last_seen = now() - interval '13 hours' WHERE hash = $1`, h("s1")) //nolint:errcheck
	if uid, _ := principal("s1"); uid != "" {
		t.Fatal("an idle session survived")
	}
	e.su.Exec(`UPDATE pqr.session SET last_seen = now(), created_at = now() - interval '8 days' WHERE hash = $1`, h("s1")) //nolint:errcheck
	if uid, _ := principal("s1"); uid != "" {
		t.Fatal("a week-old session survived")
	}
	// Removing a user revokes its sessions at once.
	call(`SELECT pqr.signin_request('analyst@a.example', $1, $2)`, h("t3"), h("b")).Scan(&ok) //nolint:errcheck
	if uid := consume("t3", "b", "s4"); uid.String != UAan {
		t.Fatalf("analyst sign-in: %v", uid)
	}
	if err := tenancy.Tx(context.Background(), e.app, principals[0].p, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE pqr.app_user SET removed_at = now() WHERE id = $1`, UAan)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if uid, _ := principal("s4"); uid != "" {
		t.Fatal("a removed user's session survived")
	}
	// One address, two memberships: the session switches between them.
	e.su.Exec(`INSERT INTO pqr.app_user (email, tenant_id, role) VALUES ('owner@a.example', $1, 'viewer')`, B) //nolint:errcheck
	call(`SELECT pqr.signin_request('owner@a.example', $1, $2)`, h("t4"), h("b")).Scan(&ok)                    //nolint:errcheck
	consume("t4", "b", "s5")
	var n int
	call(`SELECT count(*) FROM pqr.session_memberships($1)`, h("s5")).Scan(&n) //nolint:errcheck
	if n != 2 {
		t.Fatalf("%d memberships, want 2", n)
	}
	var other string
	call(`SELECT user_id::text FROM pqr.session_memberships($1) WHERE user_id <> $2`, h("s5"), UA).Scan(&other) //nolint:errcheck
	call(`SELECT pqr.session_switch($1, $2)`, h("s5"), other).Scan(&ok)                                         //nolint:errcheck
	if _, role := principal("s5"); !ok || role != "viewer" {
		t.Fatalf("switch: %v %s", ok, role)
	}
	call(`SELECT pqr.session_switch($1, $2)`, h("s5"), UB).Scan(&ok) //nolint:errcheck
	if ok {
		t.Fatal("switched to another address's membership")
	}
	// The tables behind sign-in are not readable directly.
	if _, err := e.app.Exec(`SELECT * FROM pqr.session`); !denied(err) {
		t.Fatalf("session table readable: %v", err)
	}
}

func TestServiceFunctions(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	// Only the service context may call the cross-tenant steps.
	for _, q := range []string{`SELECT count(*) FROM pqr.due_campaigns(now() + interval '2 days')`, `SELECT pqr.monitor_sync()`,
		`SELECT count(*) FROM pqr.tenants_with('ratings')`} {
		var n int
		err := tenancy.Tx(ctx, e.app, principals[0].p, func(tx *sql.Tx) error { return tx.QueryRow(q).Scan(&n) })
		if err == nil && n != 0 {
			t.Errorf("A-owner: %s gave %d", q, n)
		}
	}
	err := tenancy.Tx(ctx, e.app, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM pqr.due_campaigns(now() + interval '2 days')`).Scan(&n); err != nil {
			return err
		}
		if n != 1 {
			t.Errorf("%d due campaigns, want B's unsent one", n)
		}
		if err := tx.QueryRow(`SELECT pqr.monitor_sync()`).Scan(&n); err != nil {
			return err
		}
		// Six live endpoints (A excluded www.payroll.example, but B monitors S1
		// too), from migration 0005 the three suppliers' zones for DNSSEC, and
		// from 0008 the four identity providers (Stage 5).
		if n != 13 {
			t.Errorf("monitor_sync wants %d targets, want 13", n)
		}
		if err := tx.QueryRow(`SELECT count(*) FROM pqr.target_tenants((SELECT id FROM pqr.target WHERE host = 'api.payroll.example'))`).Scan(&n); err != nil {
			return err
		}
		if n != 2 {
			t.Errorf("api.payroll.example touches %d tenant-supplier pairs, want 2", n)
		}
		var w float64
		if err := tx.QueryRow(`SELECT wait_s FROM pqr.take(ARRAY['vhost:a', 'addr:b'], ARRAY[1, 10]::float8[], ARRAY[1, 10]::float8[])`).Scan(&w); err != nil {
			return err
		}
		if w != 0 {
			t.Errorf("first take waits %v", w)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The supplier's submission marks only campaigns addressed to it.
	var n int
	tenancy.Tx(ctx, e.app, principals[4].p, func(tx *sql.Tx) error { return tx.QueryRow(`SELECT pqr.campaign_submitted()`).Scan(&n) }) //nolint:errcheck
	if n != 1 {
		t.Errorf("campaign_submitted marked %d, want 1", n)
	}
}

// TestPlantedWeaknessesAreCaught: the suite was tested. Each weakened policy
// below must be reported by the read or write checks that pass on the real
// schema.
func TestPlantedWeaknessesAreCaught(t *testing.T) {
	for _, w := range []struct{ name, sql string }{
		{"any buyer sees every discovered endpoint", `DROP POLICY e_read ON pqr.endpoint;
			CREATE POLICY e_read ON pqr.endpoint FOR SELECT TO pqr_app USING ((tenant_id = pqr.cur_tenant() AND pqr.buyer_reads())
			  OR (tenant_id IS NULL AND pqr.buyer_reads()) OR pqr.is_service())`},
		{"an audit entry may name another tenant", `DROP POLICY l_ins ON audit.log;
			CREATE POLICY l_ins ON audit.log FOR INSERT TO pqr_app WITH CHECK (pqr.cur_tenant() IS NOT NULL OR pqr.cur_supplier() IS NOT NULL)`},
		// (Dropping the revoked_at test from an_buyer alone is not a hole: the
		// subquery reads release_grant under its own policy, which hides revoked
		// grants. So the planted weakness here releases drafts instead.)
		{"draft answers are released", `DROP POLICY an_buyer ON pqr.answer;
			CREATE POLICY an_buyer ON pqr.answer FOR SELECT TO pqr_app USING (pqr.buyer_reads()
			  AND EXISTS (SELECT 1 FROM pqr.release_grant g WHERE g.tenant_id = pqr.cur_tenant() AND g.supplier_id = answer.supplier_id
			  AND g.artefact_id IS NULL AND g.revoked_at IS NULL))`},
		{"viewers may delete", `DROP POLICY df_del ON pqr.data_flow;
			CREATE POLICY df_del ON pqr.data_flow FOR DELETE TO pqr_app USING (tenant_id = pqr.cur_tenant() AND pqr.buyer_reads())`},
	} {
		t.Run(w.name, func(t *testing.T) {
			e := setup(t)
			if _, err := e.su.Exec(`SET ROLE pqr_owner; ` + w.sql + `; RESET ROLE`); err != nil {
				t.Fatal(err)
			}
			r, wr := e.checkReads(t), e.checkWrites(t)
			if len(r.bad)+len(wr.bad) == 0 {
				t.Fatalf("not caught: %s", w.name)
			}
			t.Logf("caught: %s", append(r.bad, wr.bad...)[0])
		})
	}
}
