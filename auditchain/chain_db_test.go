package auditchain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/auditlog"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/store/storetest"
	"github.com/paymanprime/rating_pqc/tenancy"
)

const (
	tA = "0000000a-0000-4000-8000-000000000000"
	tB = "0000000b-0000-4000-8000-000000000000"
	sX = "0000000c-0000-4000-8000-0000000000c1"
)

func setup(t *testing.T) (su, app *sql.DB) {
	t.Helper()
	su = storetest.New(t)
	app, _ = storetest.Roles(t, su)
	for _, q := range []string{
		`INSERT INTO pqr.tenant (id, name) VALUES ('` + tA + `', 'Alpha'), ('` + tB + `', 'Beta')`,
		`INSERT INTO pqr.supplier (id, name, domain) VALUES ('` + sX + `', 'Xmail', 'xmail.example')`,
	} {
		if _, err := su.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return su, app
}

func owner(tenant string) tenancy.Principal {
	return tenancy.Principal{Tenant: tenant, User: "0000000a-0000-4000-8000-0000000000a1", Role: tenancy.Owner, Actor: "user:ana@bank.example"}
}

// write appends records as the tenant's owner, in transactions of one to
// five, one in ten rolled back; objects carry separators, a newline,
// non-ASCII text and the empty string.
func write(t *testing.T, app *sql.DB, tenant string, txs int, seed uint64) int {
	t.Helper()
	r := mrand.New(mrand.NewPCG(seed, 6))
	objects := []string{"evidence/a;b", "line\nbreak", "Zürich ✓", "", "7:x;y;", "supplier:" + sX}
	kept := 0
	for i := 0; i < txs; i++ {
		n := 1 + r.IntN(5)
		rollback := r.IntN(10) == 0
		ctx := context.Background()
		tx, err := app.BeginTx(ctx, nil)
		if err != nil {
			t.Error(err)
			return kept
		}
		p := owner(tenant)
		if err := tenancy.Set(ctx, tx, p); err != nil {
			t.Error(err)
			return kept
		}
		for k := 0; k < n; k++ {
			if err := tenancy.Audit(ctx, tx, p, "evidence.read", objects[r.IntN(len(objects))], fmt.Sprintf("detail %d;%d", i, k)); err != nil {
				t.Error(err)
				tx.Rollback() //nolint:errcheck
				return kept
			}
		}
		if rollback {
			tx.Rollback() //nolint:errcheck
			continue
		}
		if err := tx.Commit(); err != nil {
			t.Error(err)
			return kept
		}
		kept += n
	}
	return kept
}

func dbVerify(t *testing.T, q *sql.DB, tenant string) (int64, sql.NullInt64) {
	t.Helper()
	var n int64
	var bad sql.NullInt64
	if err := q.QueryRow(`SELECT records, first_bad FROM audit.verify($1)`, tenant).Scan(&n, &bad); err != nil {
		t.Fatal(err)
	}
	return n, bad
}

func export(t *testing.T, app *sql.DB, tenant string, after int64) string {
	t.Helper()
	var b bytes.Buffer
	err := tenancy.Tx(context.Background(), app, owner(tenant), func(tx *sql.Tx) error {
		for {
			last, n, err := Export(context.Background(), tx, tenant, after, 1000, &b)
			if err != nil || n == 0 {
				return err
			}
			after = last
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func checkpoints(t *testing.T, app *sql.DB, tenant string) []auditlog.Checkpoint {
	t.Helper()
	var cps []auditlog.Checkpoint
	err := tenancy.Tx(context.Background(), app, owner(tenant), func(tx *sql.Tx) error {
		var err error
		cps, err = Checkpoints(context.Background(), tx, tenant, 0, 1<<62)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return cps
}

// TestChain (X-03): eight concurrent writers on two tenants; both chains
// whole, in commit order, with no gaps; the database's export verified by
// the published Go verifier with checkpoints the job signed; every tamper
// case of the plan's table rejected, the owner's perfect rewrite included.
func TestChain(t *testing.T) {
	su, app := setup(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	var mu sync.Mutex
	kept := map[string]int{}
	start := time.Now()
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			tenant := []string{tA, tB}[w%2]
			n := write(t, app, tenant, 60, uint64(w))
			mu.Lock()
			kept[tenant] += n
			mu.Unlock()
		}(w)
	}
	wg.Wait()
	took := time.Since(start)
	total := kept[tA] + kept[tB]
	t.Logf("%d records chained by 8 writers on two tenants in %v (%.0f a second)", total, took.Round(time.Millisecond), float64(total)/took.Seconds())
	for _, tn := range []string{tA, tB} {
		n, bad := dbVerify(t, su, tn)
		var head int64
		_ = su.QueryRow(`SELECT seq FROM audit.head WHERE tenant_id = $1`, tn).Scan(&head)
		if bad.Valid || n != int64(kept[tn]) || head != n {
			t.Fatalf("tenant %s: %d records (want %d), head %d, first bad %v", tn, n, kept[tn], head, bad)
		}
		var backwards int
		_ = su.QueryRow(`SELECT count(*) FROM (SELECT at < lag(at) OVER (ORDER BY seq) AS b FROM audit.log WHERE tenant_id = $1) x WHERE b`, tn).Scan(&backwards)
		if backwards != 0 {
			t.Errorf("tenant %s: time goes backwards %d times", tn, backwards)
		}
	}
	// A reader in another time zone and date style verifies the same chain.
	if _, err := su.Exec(`SET TIME ZONE 'Asia/Kolkata'; SET DateStyle = 'SQL, DMY'`); err != nil {
		t.Fatal(err)
	}
	if _, bad := dbVerify(t, su, tA); bad.Valid {
		t.Fatalf("verification depends on the session's settings: %v", bad)
	}

	// Checkpoints, signed by the job; the export verifies with them.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer := Ed25519Signer{Key: priv, Label: "pqr-audit-test"}
	j := &Jobs{DB: app, Signer: signer}
	if n, err := j.Checkpoint(ctx); err != nil || n != 3 { // A, B and the platform chain
		t.Fatalf("checkpoints: %d %v", n, err)
	}
	if n, _ := j.Checkpoint(ctx); n != 0 {
		t.Errorf("a second run signed %d unmoved heads", n)
	}
	var legacy int
	_ = su.QueryRow(`SELECT count(*) FROM audit.legacy_checkpoint`).Scan(&legacy)
	if legacy != 1 {
		t.Errorf("the Stage 3 log's head has %d signatures", legacy)
	}
	cps := checkpoints(t, app, tA)
	exp := export(t, app, tA, 0)
	start = time.Now()
	rep, err := auditlog.Verify(strings.NewReader(exp), tA, auditlog.Anchor{Hash: auditlog.Genesis}, cps, signer.Verifier())
	if err != nil || rep.Records != kept[tA] || rep.SignedThrough != int64(kept[tA]) || rep.Unsigned != 0 {
		t.Fatalf("the database's export: %+v %v", rep, err)
	}
	t.Logf("tenant A's export: %d records verified by the Go verifier in %v", rep.Records, time.Since(start).Round(time.Millisecond))
	// An incremental export from an anchor, and not without it.
	var anchor auditlog.Anchor
	_ = tenancy.Tx(ctx, app, owner(tA), func(tx *sql.Tx) error {
		anchor, err = Anchor(ctx, tx, tA, 100)
		return err
	})
	if rep, err := auditlog.Verify(strings.NewReader(export(t, app, tA, 100)), tA, anchor, cps, signer.Verifier()); err != nil || rep.First != 101 {
		t.Errorf("export from the anchor at 100: %+v %v", rep, err)
	}
	if _, err := auditlog.Verify(strings.NewReader(export(t, app, tA, 100)), tA, auditlog.Anchor{Hash: auditlog.Genesis}, cps, signer.Verifier()); err == nil {
		t.Error("a partial export verified without its anchor")
	}
	// B's owner sees none of A's records; A's export holds none of B's.
	var seen int
	_ = tenancy.Tx(ctx, app, owner(tB), func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM audit.log WHERE tenant_id = $1`, tA).Scan(&seen)
	})
	if seen != 0 {
		t.Errorf("B's owner sees %d of A's records", seen)
	}

	// Append-only, for the application and for the table's owner.
	for _, q := range []string{`UPDATE audit.log SET object = 'x' WHERE tenant_id = '` + tA + `' AND seq = 5`,
		`DELETE FROM audit.log WHERE tenant_id = '` + tA + `' AND seq = 5`, `TRUNCATE audit.log`,
		`UPDATE audit.checkpoint SET sig = '\x00'`, `INSERT INTO pqr.audit_log (actor, action, object, prev, hash) VALUES ('a', 'b', 'c', '', '')`} {
		if _, err := su.Exec(q); err == nil {
			t.Errorf("the owner could: %s", q)
		}
	}
	if _, err := app.Exec(`UPDATE audit.log SET object = 'x'`); err == nil {
		t.Error("the application role updated the log")
	}

	// The owner's perfect rewrite: triggers off, record 50 edited, every
	// later hash recomputed. The database's check accepts it; the signed
	// checkpoints do not.
	if _, err := su.Exec(`ALTER TABLE audit.log DISABLE TRIGGER USER;
		UPDATE audit.log SET object = 'evidence/never-happened' WHERE tenant_id = '` + tA + `' AND seq = 50;
		DO $$ DECLARE r record; p bytea; BEGIN
		  SELECT hash INTO p FROM audit.log WHERE tenant_id = '` + tA + `' AND seq = 49;
		  FOR r IN SELECT * FROM audit.log WHERE tenant_id = '` + tA + `' AND seq >= 50 ORDER BY seq LOOP
		    UPDATE audit.log SET prev = p, hash = sha256(p || audit.canon(r.seq, r.at, r.tenant_id, r.supplier_id, r.actor, r.action, r.object, r.detail))
		     WHERE tenant_id = r.tenant_id AND seq = r.seq RETURNING hash INTO p;
		  END LOOP; END $$;
		ALTER TABLE audit.log ENABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
	if _, bad := dbVerify(t, su, tA); bad.Valid {
		t.Fatalf("the rewrite was meant to be consistent: %v", bad)
	}
	_, err = auditlog.Verify(strings.NewReader(export(t, app, tA, 0)), tA, auditlog.Anchor{Hash: auditlog.Genesis}, cps, signer.Verifier())
	if err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Fatalf("the owner's rewrite was not caught: %v", err)
	}
	t.Logf("owner's rewrite from seq 50 rejected: %v", err)

	// The platform chain: a supplier contact's records, under its supplier.
	sp := tenancy.Principal{Supplier: sX, User: "0000000c-0000-4000-8000-0000000000c9", Role: tenancy.Supplier, Actor: "user:x@xmail.example"}
	if err := tenancy.Tx(ctx, app, sp, func(tx *sql.Tx) error { return tenancy.Audit(ctx, tx, sp, "evidence.upload", "artefact:1", "") }); err != nil {
		t.Fatal(err)
	}
	var first, sup string
	_ = su.QueryRow(`SELECT action FROM audit.log WHERE tenant_id = $1 AND seq = 1`, tenancy.PlatformChain).Scan(&first)
	_ = su.QueryRow(`SELECT supplier_id::text FROM audit.log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1`, tenancy.PlatformChain).Scan(&sup)
	if first != "audit.chain-continued" || sup != sX {
		t.Errorf("platform chain: first %q, last supplier %q", first, sup)
	}
	// A buyer's owner cannot write into the platform chain or another tenant's.
	for _, ten := range []string{tenancy.PlatformChain, tB} {
		err := tenancy.Tx(ctx, app, owner(tA), func(tx *sql.Tx) error {
			_, err := tx.Exec(`INSERT INTO audit.log (tenant_id, actor, action, object) VALUES ($1, 'x', 'y', 'z')`, ten)
			return err
		})
		if err == nil {
			t.Errorf("A's owner wrote into chain %s", ten)
		}
	}
}

// TestMoveImportAndPurge: a tenant's chain continues verbatim in the other
// stack (each record must extend the head with its own hash), and leaves
// this one only once the directory names the other stack.
func TestMoveImportAndPurge(t *testing.T) {
	su, app := setup(t)
	write(t, app, tA, 20, 1)
	write(t, app, tB, 5, 2)
	dst := storetest.New(t)
	rs, err := su.Query(`SELECT tenant_id, seq, at, supplier_id, actor, action, object, detail, prev, hash FROM audit.log WHERE tenant_id = $1 ORDER BY seq`, tA)
	if err != nil {
		t.Fatal(err)
	}
	type rec struct {
		ten, sup                      sql.NullString
		seq                           int64
		at                            time.Time
		actor, action, object, detail string
		prev, hash                    []byte
	}
	var recs []rec
	for rs.Next() {
		var r rec
		if err := rs.Scan(&r.ten, &r.seq, &r.at, &r.sup, &r.actor, &r.action, &r.object, &r.detail, &r.prev, &r.hash); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
	rs.Close()
	insert := func(tx *sql.Tx, r rec) error {
		_, err := tx.Exec(`INSERT INTO audit.log (tenant_id, seq, at, supplier_id, actor, action, object, detail, prev, hash)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`, r.ten, r.seq, r.at, r.sup, r.actor, r.action, r.object, r.detail, r.prev, r.hash)
		return err
	}
	// A record changed in transit is refused, and nothing is kept.
	tx, _ := dst.Begin()
	_, _ = tx.Exec(`SET LOCAL pqr.audit_import = 'on'`)
	bad := recs[3]
	bad.object += "!"
	for i, r := range recs {
		if i == 3 {
			r = bad
		}
		if err = insert(tx, r); err != nil {
			break
		}
	}
	tx.Rollback() //nolint:errcheck
	if err == nil || !strings.Contains(err.Error(), "does not extend") {
		t.Fatalf("a changed record was imported: %v", err)
	}
	// The chain, imported verbatim: the heads agree.
	tx, _ = dst.Begin()
	_, _ = tx.Exec(`SET LOCAL pqr.audit_import = 'on'`)
	for _, r := range recs {
		if err := insert(tx, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var srcHead, dstHead []byte
	_ = su.QueryRow(`SELECT hash FROM audit.head WHERE tenant_id = $1`, tA).Scan(&srcHead)
	_ = dst.QueryRow(`SELECT hash FROM audit.head WHERE tenant_id = $1`, tA).Scan(&dstHead)
	if !bytes.Equal(srcHead, dstHead) {
		t.Fatalf("heads differ after the import: %s vs %s", hex.EncodeToString(srcHead), hex.EncodeToString(dstHead))
	}
	// The application role cannot import, even naming the setting.
	appDst, _ := storetest.Roles(t, dst)
	err = tenancy.Tx(context.Background(), appDst, owner(tA), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`SET LOCAL pqr.audit_import = 'on'`); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO audit.log (tenant_id, seq, at, actor, action, object, prev, hash) VALUES ($1, 999, now(), 'a', 'b', 'c', $2, $2)`,
			tA, make([]byte, 32))
		return err
	})
	if err == nil {
		t.Error("the application role supplied a record's seq and hash")
	}
	// The purge: refused while the directory says the tenant lives here,
	// and for a tenant that has not moved; allowed once it has.
	purge := func(tenant string) error {
		tx, _ := su.Begin()
		defer tx.Rollback() //nolint:errcheck
		if _, err := tx.Exec(`SELECT set_config('pqr.audit_purge', $1, true)`, tenant); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM audit.log WHERE tenant_id = $1`, tenant); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := purge(tA); err == nil {
		t.Fatal("purged a tenant the directory places here")
	}
	if _, err := su.Exec(`INSERT INTO directory.tenant_region (tenant_id, region) VALUES ($1, 'eu') ON CONFLICT (tenant_id) DO UPDATE SET region = 'eu'`, tA); err != nil {
		t.Fatal(err)
	}
	if err := purge(tB); err == nil {
		t.Error("purged a tenant that has not moved")
	}
	if err := purge(tA); err != nil {
		t.Fatalf("purge after the move: %v", err)
	}
	var left, head int64
	_ = su.QueryRow(`SELECT count(*) FROM audit.log WHERE tenant_id = $1`, tA).Scan(&left)
	_ = su.QueryRow(`SELECT seq FROM audit.head WHERE tenant_id = $1`, tA).Scan(&head)
	if left != 0 || head != int64(len(recs)) {
		t.Errorf("after the purge: %d records, head %d", left, head)
	}
	// The moved tenant's head is neither due a checkpoint nor reported broken.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	j := &Jobs{DB: app, Signer: Ed25519Signer{Key: priv, Label: "t"}}
	if _, err := j.Checkpoint(context.Background()); err != nil {
		t.Errorf("checkpoint with a moved tenant: %v", err)
	}
	if bad, err := j.Broken(context.Background()); err != nil || len(bad) != 0 {
		t.Errorf("broken chains: %v %v", bad, err)
	}
}

type memBucket struct {
	mu  sync.Mutex
	obj map[string][]byte
}

func (m *memBucket) PutObject(_ context.Context, bucket, key, _ string, body []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.obj[bucket+"/"+key] = append([]byte(nil), body...)
	return nil
}

// TestDeliver: an Enterprise tenant's new records go to its bucket daily,
// with the checkpoints covering them; the next delivery starts where the
// last stopped; a tenant without the flag gets nothing.
func TestDeliver(t *testing.T) {
	su, app := setup(t)
	ctx := context.Background()
	for _, q := range []string{
		`INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) VALUES ('` + tA + `', 'audit_export', true, 't')`,
		`INSERT INTO pqr.audit_destination (tenant_id, bucket, created_by) VALUES ('` + tA + `', 'alpha-siem', gen_random_uuid()), ('` + tB + `', 'beta-siem', gen_random_uuid())`,
	} {
		if _, err := su.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	n := write(t, app, tA, 10, 3)
	write(t, app, tB, 3, 4)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer := Ed25519Signer{Key: priv, Label: "t"}
	b := &memBucket{obj: map[string][]byte{}}
	day := time.Date(2027, 11, 3, 4, 0, 0, 0, time.UTC)
	j := &Jobs{DB: app, Signer: signer, Bucket: b, Now: func() time.Time { return day }}
	if _, err := j.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	if err := j.deliver(ctx, nil, jobqJob()); err != nil {
		t.Fatal(err)
	}
	if len(b.obj) != 2 {
		t.Fatalf("objects: %v", keysOf(b.obj))
	}
	lines := b.obj["alpha-siem/pqr-audit/"+tA+"/2027/11/03/000000000001-"+fmt.Sprintf("%012d", n)+".jsonl"]
	cpb := b.obj["alpha-siem/pqr-audit/"+tA+"/2027/11/03/000000000001-"+fmt.Sprintf("%012d", n)+".checkpoints.json"]
	var cps []auditlog.Checkpoint
	if err := json.Unmarshal(cpb, &cps); err != nil {
		t.Fatalf("%v: %v", keysOf(b.obj), err)
	}
	if rep, err := auditlog.Verify(bytes.NewReader(lines), tA, auditlog.Anchor{Hash: auditlog.Genesis}, cps, signer.Verifier()); err != nil || rep.Records != n || rep.Unsigned != 0 {
		t.Fatalf("delivered: %+v %v", rep, err)
	}
	// The next day: only what is new.
	write(t, app, tA, 2, 5)
	day = day.Add(24 * time.Hour)
	if err := j.deliver(ctx, nil, jobqJob()); err != nil {
		t.Fatal(err)
	}
	if len(b.obj) != 4 {
		t.Errorf("objects after the second day: %v", keysOf(b.obj))
	}
	var last int64
	_ = su.QueryRow(`SELECT last_seq FROM pqr.audit_destination WHERE tenant_id = $1`, tA).Scan(&last)
	var head int64
	_ = su.QueryRow(`SELECT seq FROM audit.head WHERE tenant_id = $1`, tA).Scan(&head)
	if last != head {
		t.Errorf("delivered through %d, head %d", last, head)
	}
}

func keysOf(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func jobqJob() jobq.Job { return jobq.Job{} }
