package store_test

import (
	"context"
	"testing"

	"github.com/paymanprime/rating_pqc/store"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

func TestMigrate(t *testing.T) {
	db := storetest.New(t) // migrated once already
	ctx := context.Background()
	again, err := store.Migrate(ctx, db)
	if err != nil || len(again) != 0 {
		t.Fatalf("second run applied %v, %v", again, err)
	}
	names, _ := store.Migrations()
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM schema_migration`).Scan(&n); err != nil || n != len(names) || n < 2 {
		t.Fatalf("%d recorded of %d: %v", n, len(names), err)
	}
	var public string
	if err := db.QueryRowContext(ctx, `SELECT value::text FROM flag WHERE name = 'free_check_public'`).Scan(&public); err != nil || public != "false" {
		t.Fatalf("free_check_public = %q, %v", public, err)
	}
	// The plan's constraints hold.
	if _, err := db.ExecContext(ctx, `INSERT INTO free_check (id, email, email_domain, source_net, state, verify_hash, status_hash)
		VALUES (gen_random_uuid(), 'a@b.example', 'b.example', '198.51.100.0/24', 'nonsense', '\x00', '\x01')`); err == nil {
		t.Fatal("an unknown state was accepted")
	}
}

func TestSetRolePasswords(t *testing.T) {
	db := storetest.New(t)
	ctx := context.Background()
	// Roles are cluster-wide and other packages' tests connect as them in
	// parallel, so this sets the shared test passwords; the quoting is
	// format's %L, checked here on a value that needs it.
	if err := store.SetRolePasswords(ctx, db, storetest.AppPassword, storetest.GraderPassword); err != nil {
		t.Fatal(err)
	}
	var stmt string
	if err := db.QueryRowContext(ctx, `SELECT format('ALTER ROLE %I LOGIN PASSWORD %L', 'pqr_app', $1::text)`, `it's a \ test`).Scan(&stmt); err != nil ||
		stmt != `ALTER ROLE pqr_app LOGIN PASSWORD E'it''s a \\ test'` {
		t.Fatalf("quoting: %q %v", stmt, err)
	}
	var can bool
	if err := db.QueryRowContext(ctx, `SELECT rolcanlogin FROM pg_roles WHERE rolname = 'pqr_app'`).Scan(&can); err != nil || !can {
		t.Fatalf("pqr_app cannot log in: %v", err)
	}
}
