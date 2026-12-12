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
	"strings"
	"sync"
	"testing"
	"time"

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

// Test passwords for the Stage 3 roles. Roles are cluster-wide, so every test
// database shares them; the passwords only ever exist on test servers.
const (
	AppPassword    = "pqr-test-app"
	GraderPassword = "pqr-test-grader"
)

var (
	rolesOnce sync.Once
	rolesErr  error
)

var userRE = regexp.MustCompile(`user=\S+`)
var passwordRE = regexp.MustCompile(`password=\S+`)

// Roles returns connections to db's database as pqr_app and pqr_grader, the
// roles the application and the signer's tools use: not superusers, and
// unable to bypass row security, so tests see what production sees.
func Roles(t testing.TB, db *sql.DB) (app, grader *sql.DB) {
	t.Helper()
	ctx := context.Background()
	var name string
	if err := db.QueryRowContext(ctx, `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	// Once per test process; packages run in parallel processes, so a
	// concurrent ALTER ROLE from another one is retried.
	rolesOnce.Do(func() {
		for _, r := range [][2]string{{"pqr_app", AppPassword}, {"pqr_grader", GraderPassword}} {
			for try := 0; ; try++ {
				_, err := db.ExecContext(ctx, fmt.Sprintf("ALTER ROLE %s LOGIN PASSWORD '%s'", r[0], r[1]))
				if err == nil {
					break
				}
				if try == 20 || !strings.Contains(err.Error(), "concurrently") {
					rolesErr = err
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
	})
	if rolesErr != nil {
		t.Fatal(rolesErr)
	}
	open := func(user, pw string) *sql.DB {
		dsn := dbnameRE.ReplaceAllString(os.Getenv("PQR_TEST_DATABASE_URL"), "dbname="+name)
		if !dbnameRE.MatchString(dsn) {
			dsn += " dbname=" + name
		}
		dsn = userRE.ReplaceAllString(dsn, "user="+user)
		if passwordRE.MatchString(dsn) {
			dsn = passwordRE.ReplaceAllString(dsn, "password="+pw)
		} else {
			dsn += " password=" + pw
		}
		c, err := store.Open(ctx, dsn)
		if err != nil {
			t.Fatalf("connecting as %s: %v", user, err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	return open("pqr_app", AppPassword), open("pqr_grader", GraderPassword)
}
