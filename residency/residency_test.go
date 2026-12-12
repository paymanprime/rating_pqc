package residency

import (
	"context"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/store/storetest"
)

// TestGuard: clean as migrated, and each of the plan's five mistakes, and a
// sixth (a schema-wide publication), is caught; clean again after undoing
// each (X-07, "guard on every migration").
func TestGuard(t *testing.T) {
	db := storetest.New(t)
	ctx := context.Background()
	v, err := Violations(ctx, db)
	if err != nil || len(v) != 0 {
		t.Fatalf("as built: %v %v", v, err)
	}
	if err := Publish(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := Publish(ctx, db); err != nil { // idempotent
		t.Fatal(err)
	}
	if v, _ := Violations(ctx, db); len(v) != 0 {
		t.Fatalf("published: %v", v)
	}
	// The replication role, made twice (the second sets its password).
	for i := 0; i < 2; i++ {
		if err := Role(ctx, db, "a-test-password-of-some-length"); err != nil {
			t.Fatal(err)
		}
	}
	if err := Role(ctx, db, "short"); err == nil {
		t.Error("a short password was accepted")
	}
	if v, _ := Violations(ctx, db); len(v) != 0 {
		t.Fatalf("with the replication role: %v", v)
	}
	for _, m := range []struct{ do, undo, want string }{
		{`GRANT SELECT ON pqr.answer TO pqr_replication`, `REVOKE SELECT ON pqr.answer FROM pqr_replication`, "replication role can read pqr.answer"},
		{`ALTER TABLE obs.observation ADD COLUMN tenant_id uuid`, `ALTER TABLE obs.observation DROP COLUMN tenant_id`, "obs.observation.tenant_id"},
		{`ALTER PUBLICATION pqr_shared ADD TABLE pqr.answer`, `ALTER PUBLICATION pqr_shared DROP TABLE pqr.answer`, "pqr.answer"},
		{`ALTER TABLE obs.observation ADD COLUMN target bigint REFERENCES pqr.target`, `ALTER TABLE obs.observation DROP COLUMN target`, "shared table references pqr"},
		{`CREATE TABLE obs.notes (id uuid PRIMARY KEY, contact_email text)`, `DROP TABLE obs.notes`, "obs.notes.contact_email"},
		{`ALTER TABLE directory.tenant_region ADD COLUMN name text`, `ALTER TABLE directory.tenant_region DROP COLUMN name`, "directory.tenant_region.name"},
		{`CREATE PUBLICATION wide FOR TABLES IN SCHEMA obs`, `DROP PUBLICATION wide`, "publication not limited"},
	} {
		if _, err := db.Exec(m.do); err != nil {
			t.Fatalf("%s: %v", m.do, err)
		}
		v, err := Violations(ctx, db)
		found := false
		for _, x := range v {
			found = found || strings.Contains(x.String(), m.want)
		}
		if err != nil || !found {
			t.Errorf("not caught: %s -> %v %v", m.do, v, err)
		} else {
			t.Logf("caught: %-70s -> %v", m.do, v[0])
		}
		if _, err := db.Exec(m.undo); err != nil {
			t.Fatal(err)
		}
	}
	if v, _ := Violations(ctx, db); len(v) != 0 {
		t.Fatalf("after undoing: %v", v)
	}
}

// TestSharing: a local observation is copied into obs once; a tenant's
// region is recorded at creation; the stack is set up once.
func TestSharing(t *testing.T) {
	db := storetest.New(t)
	ctx := context.Background()
	if s, err := Stack(ctx, db); err != nil || s != US {
		t.Fatalf("default stack %q %v", s, err)
	}
	if err := Setup(ctx, db, "ap"); err == nil {
		t.Error("a stack that does not exist was accepted")
	}
	if err := Setup(ctx, db, EU); err != nil {
		t.Fatal(err)
	}
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	mustExec(`INSERT INTO pqr.tenant (id, name) VALUES ('aaaaaaaa-0000-4000-8000-000000000001', 'Bank EU')`)
	if r, err := RegionOf(ctx, db, "aaaaaaaa-0000-4000-8000-000000000001"); err != nil || r != EU {
		t.Fatalf("region %q %v", r, err)
	}
	if r, _ := RegionOf(ctx, db, "bbbbbbbb-0000-4000-8000-000000000002"); r != "" {
		t.Errorf("unknown tenant's region %q", r)
	}
	mustExec(`INSERT INTO pqr.target (host, port, protocol) VALUES ('api.supplier.example', 443, 'tls')`)
	mustExec(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome, class, detail)
		SELECT id, 'eu-central-1', 'P1a', now(), 'ok', 'hybrid', '{"summary": "X25519MLKEM768"}' FROM pqr.target`)
	var n int
	var stack, host string
	if err := db.QueryRow(`SELECT count(*), max(stack), max(host) FROM obs.observation`).Scan(&n, &stack, &host); err != nil || n != 1 || stack != EU || host != "api.supplier.example" {
		t.Fatalf("shared %d rows, stack %s host %s, %v", n, stack, host, err)
	}
	// A shared observation applied here is not shared back.
	mustExec(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome, shared_id)
		SELECT id, 'us-east-1', 'P1a', now(), 'ok', gen_random_uuid() FROM pqr.target`)
	if db.QueryRow(`SELECT count(*) FROM obs.observation`).Scan(&n); n != 1 {
		t.Errorf("%d rows after applying a shared one", n)
	}
}
