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
