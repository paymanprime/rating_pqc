package drill

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/store"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

func TestCompare(t *testing.T) {
	want := &Point{Tables: map[string]Table{"a": {3, "x"}, "b": {1, "y"}, "c": {2, "z"}}}
	got := &Point{Tables: map[string]Table{"a": {3, "x"}, "b": {1, "Y"}, "d": {0, ""}}}
	d := Compare(want, got)
	if strings.Join(d, "; ") != "b: checksum differs; c: missing in the restore; d: in the restore, not at the point" {
		t.Errorf("%v", d)
	}
	if len(Compare(want, want)) != 0 {
		t.Error("a point differs from itself")
	}
	if _, err := Load([]byte(`{"name": "x", "tables": {}}`)); err == nil {
		t.Error("an empty point was loaded")
	}
}

// TestChecksums: every table of the application's schemas, in one snapshot,
// independent of row order on disk; a changed row changes its table's
// checksum only; the quiet check sees another session.
func TestChecksums(t *testing.T) {
	db := storetest.New(t)
	ctx := context.Background()
	p, err := Checksums(ctx, db, "a")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{`"pqr"."tenant"`, `"obs"."observation"`, `"directory"."tenant_region"`, `"public"."flag"`, `"residency"."local"`} {
		if _, ok := p.Tables[n]; !ok {
			t.Errorf("%s not recorded", n)
		}
	}
	if _, err := db.Exec(`INSERT INTO pqr.tenant (id, name) VALUES ('00000000-0000-4000-8000-00000000000a', 'Alpha')`); err != nil {
		t.Fatal(err)
	}
	q, _ := Checksums(ctx, db, "b")
	if d := Compare(p, q); len(d) != 2 { // the tenant, and its directory row
		t.Errorf("one tenant later: %v", d)
	}
	// Rewriting the same rows (new physical order) changes nothing.
	if _, err := db.Exec(`VACUUM FULL pqr.tenant`); err != nil {
		t.Fatal(err)
	}
	r, _ := Checksums(ctx, db, "c")
	if d := Compare(q, r); len(d) != 0 {
		t.Errorf("after VACUUM FULL: %v", d)
	}
	db.SetMaxIdleConns(0)
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := Quiet(ctx, conn); err != nil {
		t.Errorf("alone: %v", err)
	}
	var dsn string
	_ = conn.QueryRowContext(ctx, `SELECT current_database()`).Scan(&dsn)
	other, err := store.Open(ctx, strings.Replace(os.Getenv("PQR_TEST_DATABASE_URL"), "dbname=postgres", "dbname="+dsn, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.Ping(); err != nil {
		t.Fatal(err)
	}
	if err := Quiet(ctx, conn); err == nil || !strings.Contains(err.Error(), "stop the services") {
		t.Errorf("with another session: %v", err)
	}
}

// TestRehearsal is the drill on a local PostgreSQL (CI's residency job sets
// PQR_DRILL_PGBIN and PQR_REQUIRE_DRILL; locally, point PQR_DRILL_PGBIN at
// PostgreSQL 16's binaries).
func TestRehearsal(t *testing.T) {
	bin := os.Getenv("PQR_DRILL_PGBIN")
	if bin == "" {
		if os.Getenv("PQR_REQUIRE_DRILL") != "" {
			t.Fatal("PQR_REQUIRE_DRILL is set but PQR_DRILL_PGBIN is not")
		}
		t.Skip("PQR_DRILL_PGBIN not set")
	}
	rows := 200000
	if n, err := strconv.Atoi(os.Getenv("PQR_DRILL_ROWS")); err == nil && n > 0 {
		rows = n
	}
	dir := t.TempDir() + "/drill"
	if os.Geteuid() == 0 {
		_ = os.Chmod(t.TempDir(), 0o755)
		dir = "/tmp/pqr-drill-test"
	}
	r, err := Rehearse(context.Background(), bin, dir, rows)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d observations, %.0f MiB: base backup %v; restore: untar %v, WAL replay and promotion %v; differences %v; late row absent %v; dropped table back %v",
		r.Rows, r.SizeMiB, r.Backup.Round(1e7), r.Untar.Round(1e7), r.Replay.Round(1e7), r.Differences, r.LateRowAbsent, r.DroppedBack)
	if !r.Passed() {
		t.Error("the drill failed")
	}
}

// TestSmoke: a fully migrated database passes; a missing migration, a table
// whose row-level security is no longer forced, and a residency violation
// each fail.
func TestSmoke(t *testing.T) {
	db := storetest.New(t)
	ctx := context.Background()
	ms, err := store.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	none := func(context.Context) ([]string, error) { return nil, nil }
	bad, err := Smoke(ctx, db, ms, none)
	if err != nil || len(bad) != 0 {
		t.Fatalf("a migrated database: %v %v", bad, err)
	}
	if _, err := db.Exec(`ALTER TABLE pqr.tenant NO FORCE ROW LEVEL SECURITY`); err != nil {
		t.Fatal(err)
	}
	bad, err = Smoke(ctx, db, append(ms, "9999_future.sql"), func(context.Context) ([]string, error) { return []string{"tenant rows replicated"}, nil })
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"migration not applied: 9999_future.sql", "row-level security not forced: pqr.tenant", "residency: tenant rows replicated"}
	if strings.Join(bad, "|") != strings.Join(want, "|") {
		t.Errorf("got %q\nwant %q", bad, want)
	}
}
