package residency

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/internal/tools/drill"
	"github.com/paymanprime/rating_pqc/store"
)

// TestReplication is X-07 on two PostgreSQL clusters standing in for the US
// and EU stacks (Stage 5 plan, Table "Two PostgreSQL clusters"). It needs
// PQR_RESIDENCY_US and PQR_RESIDENCY_EU: key=value connection strings of
// two superusers on clusters with wal_level = logical, usable from inside
// each server too (scripts/residency-clusters.sh starts two). CI sets
// PQR_REQUIRE_RESIDENCY.
func TestReplication(t *testing.T) {
	usBase, euBase := os.Getenv("PQR_RESIDENCY_US"), os.Getenv("PQR_RESIDENCY_EU")
	if usBase == "" || euBase == "" {
		if os.Getenv("PQR_REQUIRE_RESIDENCY") != "" {
			t.Fatal("PQR_REQUIRE_RESIDENCY is set but PQR_RESIDENCY_US or _EU is not")
		}
		t.Skip("PQR_RESIDENCY_US and PQR_RESIDENCY_EU not set; run scripts/residency-clusters.sh")
	}
	ctx := context.Background()
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	name := "res_" + hex.EncodeToString(b)
	us, usDSN := fresh(t, usBase, name)
	eu, euDSN := fresh(t, euBase, name)
	if err := Setup(ctx, eu, EU); err != nil {
		t.Fatal(err)
	}
	for _, db := range []*sql.DB{us, eu} {
		if err := Publish(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	// Each side subscribes as the other's replication role, which may read
	// only the shared tables (the guard's sixth check).
	const pw = "replication-test-password"
	for _, db := range []*sql.DB{us, eu} {
		if err := Role(ctx, db, pw); err != nil {
			t.Fatal(err)
		}
		if v, err := Violations(ctx, db); err != nil || len(v) > 0 {
			t.Fatalf("guard with the replication role: %v %v", v, err)
		}
	}
	asRole := func(dsn string) string {
		return userRE.ReplaceAllString(dsn, "user="+ReplicationRole+" password="+pw)
	}
	if err := Subscribe(ctx, us, "from_eu", asRole(euDSN), false); err != nil {
		t.Fatal(err)
	}
	if err := Subscribe(ctx, eu, "from_us", asRole(usDSN), false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = us.Exec(`DROP SUBSCRIPTION IF EXISTS from_eu`)
		_, _ = eu.Exec(`DROP SUBSCRIPTION IF EXISTS from_us`)
	})
	x := func(db *sql.DB, q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	count := func(db *sql.DB, q string, args ...any) int {
		t.Helper()
		var n int
		if err := db.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	wait := func(db *sql.DB, q string, want int, args ...any) (time.Duration, bool) {
		start := time.Now()
		for time.Since(start) < 30*time.Second {
			if count(db, q, args...) == want {
				return time.Since(start), true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return time.Since(start), false
	}
	time.Sleep(time.Second) // the apply workers start

	// 1. An observation made in either region reaches the other, once, and
	// is applied to a target the other stack wants.
	for _, db := range []*sql.DB{us, eu} {
		x(db, `INSERT INTO pqr.target (host, port, protocol) VALUES ('api.supplier.example', 443, 'tls')`)
	}
	x(us, `INSERT INTO pqr.observation (target_id, region, probe, at, outcome, class) SELECT id, 'us-east-1', 'P1a', now(), 'ok', 'hybrid' FROM pqr.target`)
	x(eu, `INSERT INTO pqr.observation (target_id, region, probe, at, outcome, class) SELECT id, 'eu-central-1', 'P1a', now(), 'ok', 'hybrid' FROM pqr.target`)
	d1, ok1 := wait(eu, `SELECT count(*) FROM obs.observation WHERE stack = 'us'`, 1)
	d2, ok2 := wait(us, `SELECT count(*) FROM obs.observation WHERE stack = 'eu'`, 1)
	if !ok1 || !ok2 {
		t.Fatalf("observations did not replicate both ways (%v, %v)", ok1, ok2)
	}
	t.Logf("PASS observations replicate both ways (%.2fs, %.2fs)", d1.Seconds(), d2.Seconds())
	time.Sleep(time.Second)
	if a, b := count(us, `SELECT count(*) FROM obs.observation`), count(eu, `SELECT count(*) FROM obs.observation`); a != 2 || b != 2 {
		t.Fatalf("loop: %d rows in the US, %d in the EU", a, b)
	}
	t.Log("PASS no loop: 2 rows on each side")
	if n := count(eu, `SELECT count(*) FROM pqr.obs_inbox`); n != 1 {
		t.Fatalf("EU inbox has %d", n)
	}
	var target sql.NullInt64
	if err := tx(eu, func(tx *sql.Tx) error {
		var id string
		if err := tx.QueryRow(`SELECT id::text FROM pqr.obs_inbox`).Scan(&id); err != nil {
			return err
		}
		return tx.QueryRow(`SELECT pqr.obs_apply($1)`, id).Scan(&target)
	}); err != nil || !target.Valid {
		t.Fatalf("apply: %v %v", target, err)
	}
	if n := count(eu, `SELECT count(*) FROM pqr.observation WHERE region = 'us-east-1' AND shared_id IS NOT NULL`); n != 1 {
		t.Fatalf("applied %d", n)
	}
	time.Sleep(500 * time.Millisecond)
	if n := count(us, `SELECT count(*) FROM obs.observation`); n != 2 {
		t.Fatalf("the applied observation came back: %d", n)
	}
	t.Log("PASS a shared observation is applied in the EU to the target it wants, and not sent back")

	// 2. An EU tenant's directory row reaches the US; its data does not.
	x(eu, `INSERT INTO pqr.tenant (id, name) VALUES ('eeeeeeee-0000-4000-8000-00000000000e', 'Bank EU')`)
	x(eu, `INSERT INTO pqr.supplier (id, name, domain) VALUES ('5e5e5e5e-0000-4000-8000-00000000005e', 'Payroll Co', 'payroll.example')`)
	x(eu, `INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ('eeeeeeee-0000-4000-8000-00000000000e', '5e5e5e5e-0000-4000-8000-00000000005e', 1)`)
	x(eu, `INSERT INTO pqr.app_user (email, tenant_id, role) VALUES ('ciso@bank-eu.example', 'eeeeeeee-0000-4000-8000-00000000000e', 'owner')`)
	x(eu, `INSERT INTO pqr.answer (supplier_id, question_id, body, status) VALUES ('5e5e5e5e-0000-4000-8000-00000000005e', 'L1', 'contact: it@payroll.example', 'submitted')`)
	if _, ok := wait(us, `SELECT count(*) FROM directory.tenant_region WHERE tenant_id = 'eeeeeeee-0000-4000-8000-00000000000e' AND region = 'eu'`, 1); !ok {
		t.Fatal("the EU tenant's directory row did not reach the US")
	}
	t.Log("PASS an EU tenant's directory row reaches the US, so the US can redirect it")
	time.Sleep(time.Second)
	leaked := count(us, `SELECT (SELECT count(*) FROM pqr.tenant) + (SELECT count(*) FROM pqr.supplier) + (SELECT count(*) FROM pqr.app_user) + (SELECT count(*) FROM pqr.answer)`)
	if leaked != 0 {
		t.Fatalf("%d tenant rows reached the US", leaked)
	}
	t.Log("PASS tenant, supplier, user and answer rows stay in the EU")

	// 3. The guard, in both, as built.
	for _, db := range []*sql.DB{us, eu} {
		if v, err := Violations(ctx, db); err != nil || len(v) != 0 {
			t.Fatalf("violations: %v %v", v, err)
		}
	}
	// A subscription set to forward is caught.
	x(us, `ALTER SUBSCRIPTION from_eu SET (origin = any)`)
	if v, _ := Violations(ctx, us); len(v) != 1 || v[0].Problem != "subscription forwards replicated rows" {
		t.Fatalf("forwarding subscription: %v", v)
	}
	x(us, `ALTER SUBSCRIPTION from_eu SET (origin = none)`)
	t.Log("PASS no violations in either stack; a forwarding subscription is caught")

	// 4. Lag for a batch of 10,000 observations.
	start := time.Now()
	x(us, `INSERT INTO pqr.target (host, port, protocol) SELECT 'h' || i || '.example', 443, 'tls' FROM generate_series(1, 10000) i`)
	x(us, `INSERT INTO pqr.observation (target_id, region, probe, at, outcome) SELECT id, 'us-west-2', 'P1a', now(), 'ok' FROM pqr.target WHERE host LIKE 'h%.example'`)
	ins := time.Since(start)
	lag, ok := wait(eu, `SELECT count(*) FROM obs.observation WHERE host LIKE 'h%.example'`, 10000)
	if !ok {
		t.Fatal("the batch did not replicate within 30 seconds")
	}
	t.Logf("PASS 10,000 observations recorded in %.2fs, all in the EU %.2fs later", ins.Seconds(), lag.Seconds())
	if n := count(eu, `SELECT count(*) FROM pqr.obs_inbox`); n != 10000 {
		t.Errorf("EU inbox: %d", n)
	}

	// 5. The restore drill's point (X-10) is refused while a subscription
	// applies the other stack's rows, and taken once it is disabled. The
	// test's own pool keeps no idle sessions, which would count as others.
	eu.SetMaxIdleConns(0)
	conn, err := eu.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := drill.Quiet(ctx, conn); err == nil || !strings.Contains(err.Error(), "from_us") {
		t.Errorf("the drill's point was allowed with the subscription on: %v", err)
	}
	x(eu, `ALTER SUBSCRIPTION from_us DISABLE`)
	// A closed session leaves pg_stat_activity a moment after the client.
	var qerr error
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if qerr = drill.Quiet(ctx, conn); qerr == nil {
			break
		}
	}
	if qerr != nil {
		t.Errorf("with the subscription disabled: %v", qerr)
	}
	x(eu, `ALTER SUBSCRIPTION from_us ENABLE`)
	t.Log("PASS the drill's point waits for the subscription to be disabled")
}

var dbnameRE = regexp.MustCompile(`dbname=\S+`)

// fresh makes and migrates a database on a cluster, and returns it with its
// key=value connection string.
var userRE = regexp.MustCompile(`user=\S+`)

func fresh(t *testing.T, base, name string) (*sql.DB, string) {
	t.Helper()
	ctx := context.Background()
	admin, err := store.Open(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	dsn := dbnameRE.ReplaceAllString(base, "dbname="+name)
	if dsn == base {
		dsn = base + " dbname=" + name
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
	return db, dsn
}

func tx(db *sql.DB, f func(*sql.Tx) error) error {
	return store.InTx(context.Background(), db, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`SET LOCAL ROLE pqr_app; SELECT set_config('app.role', 'service', true)`); err != nil {
			return err
		}
		return f(tx)
	})
}
