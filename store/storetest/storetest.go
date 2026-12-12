// Package storetest gives tests a fresh, migrated database.
//
// Tests that need PostgreSQL call New. It reads PQR_TEST_DATABASE_URL (a
// connection string to a server where it may create databases); if that is
// unset the test is skipped, unless PQR_REQUIRE_DATABASE is set, as it is in
// CI, in which case the test fails.
package storetest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"testing"

	"github.com/paymanprime/rating_pqc/store"
)

var dbnameRE = regexp.MustCompile(`dbname=\S+`)

// New creates a database for this test, migrates it, and drops it afterwards.
func New(t testing.TB) *sql.DB {
	t.Helper()
	base := os.Getenv("PQR_TEST_DATABASE_URL")
	if base == "" {
		if os.Getenv("PQR_REQUIRE_DATABASE") != "" {
			t.Fatal("PQR_TEST_DATABASE_URL is not set")
		}
		t.Skip("PQR_TEST_DATABASE_URL not set; skipping database test")
	}
	ctx := context.Background()
	admin, err := store.Open(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "t_" + hex.EncodeToString(b)
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	dsn := dbnameRE.ReplaceAllString(base, "dbname="+name)
	if dsn == base {
		dsn = fmt.Sprintf("%s dbname=%s", base, name)
	}
	db, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Close()
		_, _ = admin.ExecContext(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)")
		admin.Close()
	})
	return db
}
