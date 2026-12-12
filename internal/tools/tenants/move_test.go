package tenants

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/residency"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

const (
	mT  = "aaaaaaaa-0000-4000-8000-0000000000a1" // the tenant that moves
	mU  = "bbbbbbbb-0000-4000-8000-0000000000b1" // one that stays
	mS1 = "51515151-0000-4000-8000-000000000051" // only the mover lists it
	mS2 = "52525252-0000-4000-8000-000000000052" // both list it
)

func seedMove(t *testing.T, db *sql.DB) {
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	x(`INSERT INTO pqr.tenant (id, name) VALUES ($1, 'Bank EU'), ($2, 'Bank US')`, mT, mU)
	x(`INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) VALUES ($1, 'ratings', true, 't'), ($1, 'monitoring', true, 't'), ($2, 'ratings', true, 't')`, mT, mU)
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'Payroll', 'payroll.example'), ($2, 'Mailer', 'mailer.example')`, mS1, mS2)
	x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ($1, $3, 1), ($1, $4, 2), ($2, $4, 1)`, mT, mU, mS1, mS2)
	x(`INSERT INTO pqr.app_user (id, email, tenant_id, role) VALUES ('a0000000-0000-4000-8000-0000000000a1', 'ciso@bank-eu.example', $1, 'owner'),
		('b0000000-0000-4000-8000-0000000000b1', 'ciso@bank-us.example', $2, 'owner')`, mT, mU)
	x(`INSERT INTO pqr.app_user (id, email, supplier_id, role) VALUES ('c0000000-0000-4000-8000-0000000000c1', 'it@payroll.example', $1, 'supplier')`, mS1)
	x(`INSERT INTO pqr.session (hash, email, user_id) VALUES ('\x01', 'ciso@bank-eu.example', 'a0000000-0000-4000-8000-0000000000a1')`)
	x(`INSERT INTO pqr.endpoint (id, supplier_id, tenant_id, host, port, protocol, source, attribution) VALUES
		('e0000000-0000-4000-8000-0000000000e1', $1, NULL, 'api.payroll.example', 443, 'tls', 'discovered', 'own'),
		('e0000000-0000-4000-8000-0000000000e2', $1, $3, 'sftp.payroll.example', 22, 'ssh', 'buyer', 'declared'),
		('e0000000-0000-4000-8000-0000000000e3', $2, NULL, 'mx.mailer.example', 25, 'smtp', 'discovered', 'own')`, mS1, mS2, mT)
	x(`INSERT INTO pqr.data_flow VALUES ($1, 'e0000000-0000-4000-8000-0000000000e2', 7)`, mT)
	x(`INSERT INTO pqr.artefact (id, supplier_id, filename, state) VALUES ('f0000000-0000-4000-8000-0000000000f1', $1, 'cbom.json', 'converted'),
		('f0000000-0000-4000-8000-0000000000f2', $1, 'private.pdf', 'converted')`, mS1)
	x(`INSERT INTO pqr.answer (id, supplier_id, question_id, body, status, artefact_id) VALUES
		('d0000000-0000-4000-8000-0000000000d1', $1, 'L1', 'inventory', 'submitted', 'f0000000-0000-4000-8000-0000000000f1'),
		('d0000000-0000-4000-8000-0000000000d2', $1, 'T3', 'draft', 'draft', NULL)`, mS1)
	x(`INSERT INTO pqr.release_grant (supplier_id, tenant_id) VALUES ($1, $2)`, mS1, mT)
	x(`INSERT INTO pqr.grade_queue (supplier_id, answer_id, question_id, state, rubric, grade, graded_at, graded_by)
		VALUES ($1, 'd0000000-0000-4000-8000-0000000000d1', 'L1', 'graded', 1, 2, now(), 'C')`, mS1)
	x(`INSERT INTO pqr.campaign (tenant_id, supplier_id, tier, from_name, contact_email, contact_user, send_at, due_at, created_by, sent_at)
		VALUES ($1, $2, 1, 'Bank EU', 'it@payroll.example', 'c0000000-0000-4000-8000-0000000000c1', now(), now() + interval '30 days', gen_random_uuid(), now())`, mT, mS1)
	x(`INSERT INTO pqr.rating_snapshot (id, tenant_id, supplier_id, body, sha256) VALUES ('snap-T', $1, $2, '{"id": "snap-T"}', 'h')`, mT, mS1)
	x(`INSERT INTO pqr.rating (tenant_id, supplier_id, score, lo, hi, band, coverage, covered, applicable, s, neff, bits, method, profile, profile_hash,
		snapshot, triage_class, priority, as_of, observed_part, attested_part) VALUES ($1, $2, 41.23456789, 35, 45, 'D', 0.5, 5, 10, '[0,0.4,0.25,0,0,0,0]', 2.5,
		'b', '1.0.0', 'cnsa-aligned@0.9.0', 'h', 'snap-T', 'T2', 0.6, now(), 20.1, 21.13456789)`, mT, mS1)
	x(`INSERT INTO pqr.api_key (id, tenant_id, name, scopes, secret_sha256, created_by) VALUES ('us0123456789abcdef012345', $1, 'grc', '{read}', decode(repeat('ab', 32), 'hex'), 'a0000000-0000-4000-8000-0000000000a1')`, mT)
	x(`INSERT INTO pqr.webhook (id, tenant_id, url, events, secret, created_by) VALUES (gen_random_uuid(), $1, 'https://hooks.bank-eu.example/pqr', '{rating.changed}', decode(repeat('cd', 32), 'hex'), 'a0000000-0000-4000-8000-0000000000a1')`, mT)
	// Stage 5: the tenant's connector, with a vendor matched to its supplier.
	x(`INSERT INTO pqr.connector (id, tenant_id, platform, base_url, client_id, secret, created_by)
		VALUES ('c0000000-0000-4000-8000-0000000000cc', $1, 'servicenow', 'https://bank-eu.service-now.com', 'pqr', decode(repeat('ef', 40), 'hex'), 'a0000000-0000-4000-8000-0000000000a1')`, mT)
	x(`INSERT INTO pqr.connector_vendor (connector_id, tenant_id, vendor_id, state, supplier_id, matched_by, applied_seq)
		VALUES ('c0000000-0000-4000-8000-0000000000cc', $1, 'v0001', 'matched', $2, 'person', 7)`, mT, mS1)
	// Stage 3's log, from before it closed (the test opens it for the seed).
	x(`ALTER TABLE pqr.audit_log DISABLE TRIGGER audit_log_closed`)
	for _, a := range []struct{ tenant, action string }{{mT, "settings.update"}, {mU, "settings.update"}, {mT, "campaign.create"}, {mU, "supplier.import"}} {
		x(`INSERT INTO pqr.audit_log (tenant_id, actor, action, object, detail) VALUES ($1, 'user:x', $2, 'tenant', 'z 6')`, a.tenant, a.action)
	}
	x(`ALTER TABLE pqr.audit_log ENABLE TRIGGER audit_log_closed`)
	// Stage 6's chains: three records for the moving tenant, two for the other.
	for _, a := range []struct{ tenant, action string }{{mT, "profile.update"}, {mU, "settings.update"}, {mT, "profile.approve"}, {mT, "user.add"}, {mU, "user.add"}} {
		x(`INSERT INTO audit.log (tenant_id, actor, action, object, detail) VALUES ($1, 'user:x', $2, 'tenant', 'line;break')`, a.tenant, a.action)
	}
	x(`INSERT INTO audit.checkpoint (tenant_id, seq, hash, signed_at, alg, key_id, sig) SELECT tenant_id, seq, hash, now(), 'Ed25519', 'k', '\x01'
		FROM audit.head WHERE tenant_id = $1`, mT)
	// Stage 6: the moving tenant's linked directory, its mirror and a mapping.
	x(`INSERT INTO pqr.dsync_directory (tenant_id, directory_id, organization_id, linked_by) VALUES ($1, 'directory_EU', 'org_EU', 'a0000000-0000-4000-8000-0000000000a1')`, mT)
	x(`INSERT INTO pqr.dsync_group (tenant_id, group_id, name, present, seen_at) VALUES ($1, 'g-1', 'CISO office', true, now())`, mT)
	x(`INSERT INTO pqr.dsync_user (tenant_id, dir_user_id, email, state, active, role, user_id, seen_at)
		VALUES ($1, 'du-1', 'ciso@bank-eu.example', 'active', true, 'owner', 'a0000000-0000-4000-8000-0000000000a1', now())`, mT)
	x(`INSERT INTO pqr.dsync_member (tenant_id, group_id, dir_user_id, member, seen_at) VALUES ($1, 'g-1', 'du-1', true, now())`, mT)
	x(`INSERT INTO pqr.dsync_group_role (tenant_id, group_id, role, state, requested_by, approved_by, approved_at)
		VALUES ($1, 'g-1', 'owner', 'active', gen_random_uuid(), 'a0000000-0000-4000-8000-0000000000a1', now())`, mT)
	x(`INSERT INTO pqr.dsync_event (event_id, tenant_id, type) VALUES ('event_1', $1, 'dsync.user.created')`, mT)
}

func TestMove(t *testing.T) {
	ctx := context.Background()
	src, dst := storetest.New(t), storetest.New(t)
	if err := residency.Setup(ctx, dst, residency.EU); err != nil {
		t.Fatal(err)
	}
	seedMove(t, src)
	// The destination already holds the shared supplier (another EU tenant lists it).
	if _, err := dst.Exec(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'Mailer GmbH', 'mailer.example')`, mS2); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rep, err := Copy(ctx, src, dst, mT, "P", now)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rep.Steps {
		if s.Rows > 0 {
			t.Logf("%-18s shared=%-5v rows %3d inserted %3d match %v", s.Table, s.Shared, s.Rows, s.Inserted, s.Match)
		}
		if !s.Shared && !s.Match {
			t.Errorf("%s does not match", s.Table)
		}
	}
	if rep.Kept != 1 || len(rep.Objects) != 2 {
		t.Errorf("kept %d shared rows; objects %v", rep.Kept, rep.Objects)
	}
	count := func(db *sql.DB, q string, args ...any) int {
		t.Helper()
		var n int
		if err := db.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
		return n
	}
	// What moved: the tenant, its suppliers' released data; not the draft, not the private document.
	for q, want := range map[string]int{
		`SELECT count(*) FROM pqr.tenant`: 1, `SELECT count(*) FROM pqr.tenant_flag WHERE enabled`: 2, `SELECT count(*) FROM pqr.answer`: 1,
		`SELECT count(*) FROM pqr.artefact`: 1, `SELECT count(*) FROM pqr.grade_queue`: 1, `SELECT count(*) FROM pqr.rating`: 1,
		`SELECT count(*) FROM pqr.endpoint`: 3, `SELECT count(*) FROM pqr.campaign`: 1, `SELECT count(*) FROM pqr.webhook`: 1,
		`SELECT count(*) FROM audit.legacy_moved`: 2, `SELECT count(*) FROM audit.log WHERE tenant_id = '` + mT + `'`: 3,
		`SELECT count(*) FROM audit.checkpoint`: 1, `SELECT count(*) FROM pqr.session`: 0,
		`SELECT count(*) FROM pqr.supplier WHERE name = 'Mailer GmbH'`: 1,
		`SELECT count(*) FROM pqr.connector`:                           1, `SELECT count(*) FROM pqr.connector_vendor WHERE matched_by = 'person' AND applied_seq = 7`: 1,
	} {
		if got := count(dst, q); got != want {
			t.Errorf("destination: %s = %d, want %d", q, got, want)
		}
	}
	var score, attested float64
	_ = dst.QueryRow(`SELECT score::float8, attested_part FROM pqr.rating`).Scan(&score, &attested)
	if score != 41.23456789 || attested != 21.13456789 {
		t.Errorf("numbers changed in transit: %v %v", score, attested)
	}
	var dbroken sql.NullInt64
	var drecords int
	_ = dst.QueryRow(`SELECT records, first_bad FROM audit.verify($1)`, mT).Scan(&drecords, &dbroken)
	if dbroken.Valid || drecords != 3 || rep.Audit.Records != 3 || rep.Audit.Legacy != 2 || rep.Audit.Checkpoints != 1 {
		t.Errorf("the destination's audit chain: %d records, first bad %v; report %+v", drecords, dbroken, rep.Audit)
	}
	// The chain continues there: the next record extends the moved head.
	if _, err := dst.Exec(`INSERT INTO audit.log (tenant_id, actor, action, object) VALUES ($1, 'user:x', 'settings.update', 'tenant')`, mT); err != nil {
		t.Fatal(err)
	}
	var cbad sql.NullInt64
	if err := dst.QueryRow(`SELECT first_bad FROM audit.verify($1)`, mT).Scan(&cbad); err != nil || cbad.Valid {
		t.Errorf("the continued chain breaks at %v (%v)", cbad, err)
	}
	if n := count(src, `SELECT count(*) FROM pqr.tenant_flag WHERE tenant_id = $1 AND enabled`, mT); n != 0 {
		t.Errorf("the source still acts for the tenant: %d flags on", n)
	}
	if _, err := Copy(ctx, src, dst, mT, "P", now); err == nil || !strings.Contains(err.Error(), "already holds") {
		t.Errorf("a second copy: %v", err)
	}
	if _, err := Purge(ctx, src, mT, now); err == nil {
		t.Error("purged before the switch")
	}
	if err := Switch(ctx, src, mT, now); err != nil {
		t.Fatal(err)
	}
	if r, _ := residency.RegionOf(ctx, src, mT); r != residency.EU {
		t.Errorf("directory says %q", r)
	}
	if count(src, `SELECT count(*) FROM pqr.webhook WHERE tenant_id = $1 AND disabled_at IS NULL`, mT) != 0 ||
		count(src, `SELECT count(*) FROM pqr.connector WHERE tenant_id = $1 AND disabled_at IS NULL`, mT) != 0 ||
		count(src, `SELECT count(*) FROM pqr.session WHERE revoked_at IS NULL`) != 0 {
		t.Error("webhooks, the connector or sessions still live in the source")
	}
	if _, err := Purge(ctx, src, mT, now.Add(6*24*time.Hour)); err == nil || !strings.Contains(err.Error(), "seven days") {
		t.Errorf("purged within seven days: %v", err)
	}
	n, err := Purge(ctx, src, mT, now.Add(7*24*time.Hour+time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("purged %d rows from the source", n)
	for q, want := range map[string]int{
		`SELECT count(*) FROM pqr.tenant WHERE id = $1`: 0, `SELECT count(*) FROM pqr.supplier WHERE id = '` + mS1 + `'`: 0,
		`SELECT count(*) FROM pqr.supplier WHERE id = '` + mS2 + `'`: 1, `SELECT count(*) FROM pqr.answer`: 0, `SELECT count(*) FROM pqr.artefact`: 0,
		`SELECT count(*) FROM pqr.endpoint WHERE supplier_id = '` + mS2 + `'`: 1, `SELECT count(*) FROM pqr.app_user`: 1,
		`SELECT count(*) FROM pqr.audit_log WHERE tenant_id = $1`: 0, `SELECT count(*) FROM pqr.audit_log WHERE redacted_at IS NOT NULL`: 2,
		`SELECT count(*) FROM pqr.audit_log WHERE tenant_id = '` + mU + `'`: 2, `SELECT count(*) FROM pqr.tenant_flag`: 1,
		`SELECT count(*) FROM audit.log WHERE tenant_id = $1`: 0, `SELECT count(*) FROM audit.checkpoint WHERE tenant_id = $1`: 0,
		`SELECT count(*) FROM audit.head WHERE tenant_id = $1`: 1, `SELECT count(*) FROM audit.log WHERE tenant_id = '` + mU + `'`: 2,
	} {
		args := []any{}
		if strings.Contains(q, "$1") {
			args = append(args, mT)
		}
		if got := count(src, q, args...); got != want {
			t.Errorf("source after the purge: %s = %d, want %d", q, got, want)
		}
	}
	var broken sql.NullInt64
	_ = src.QueryRow(`SELECT pqr.audit_verify()`).Scan(&broken)
	if broken.Valid {
		t.Errorf("the source's audit chain breaks at %d after redaction", broken.Int64)
	}
	if v, _ := residency.Violations(ctx, src); len(v) != 0 {
		t.Errorf("violations: %v", v)
	}
}

// notMoved are the tables holding a tenant's rows that a move does not copy,
// and why.
var notMoved = map[string]string{
	"webhook_delivery": "deliveries in flight end at the switch; the new region's are its own",
	"tenant_move":      "the move's own record, kept in the source",
	"audit_log":        "Stage 3's closed log: the tenant's entries go to audit.legacy_moved there, and are redacted here at the purge",
}

// TestMoveCoversEveryTable: every table with a tenant's rows is either copied
// by a move or named in notMoved with the reason it is not, so a table added
// later cannot be left behind silently.
func TestMoveCoversEveryTable(t *testing.T) {
	db := storetest.New(t)
	rs, err := db.Query(`SELECT DISTINCT c.relname FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'pqr' AND c.relkind IN ('r', 'p') AND a.attname = 'tenant_id' AND NOT a.attisdropped ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	copied := map[string]bool{}
	for _, s := range moveSteps {
		copied[s.table] = true
	}
	for rs.Next() {
		var table string
		if err := rs.Scan(&table); err != nil {
			t.Fatal(err)
		}
		if !copied[table] && notMoved[table] == "" {
			t.Errorf("pqr.%s holds tenants' rows: copy it in moveSteps, or say in notMoved why not", table)
		}
	}
}
