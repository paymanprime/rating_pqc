package app

import (
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/store/storetest"
)

// The query check at 500 suppliers (Stage 3 plan, "Environments"): four
// buyers with 500 suppliers each, eight endpoints apiece with observations,
// and two ratings per supplier. The pages a buyer opens most must stay quick
// with row security on, and every plan is printed for review.
func TestPagesAt500Suppliers(t *testing.T) {
	if testing.Short() {
		t.Skip("seeds 16,000 endpoints")
	}
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	start := time.Now()
	x(`INSERT INTO pqr.tenant (id, name) SELECT ('00000000-0000-4000-8000-00000000000' || n)::uuid, 'Buyer ' || n FROM generate_series(1, 4) n`)
	x(`INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) SELECT t.id, f, true, 't' FROM pqr.tenant t,
		unnest(ARRAY['import', 'campaigns', 'monitoring', 'ratings']) f`)
	x(`INSERT INTO pqr.supplier (id, name, domain) SELECT gen_random_uuid(), 'Supplier ' || n, 'supplier-' || n || '.com' FROM generate_series(1, 2000) n`)
	// Each buyer monitors 500 suppliers; neighbouring buyers share half of theirs.
	x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier)
		SELECT t.id, s.id, 1 + (abs(hashtext(s.id::text)) % 4) FROM pqr.tenant t
		JOIN (SELECT id, row_number() OVER (ORDER BY domain) - 1 AS i FROM pqr.supplier) s
		  ON s.i >= (right(t.id::text, 1)::int - 1) * 250 AND s.i < (right(t.id::text, 1)::int - 1) * 250 + 500`)
	x(`INSERT INTO pqr.endpoint (supplier_id, host, port, protocol, role, source, attribution)
		SELECT s.id, 'h' || k || '.' || s.domain, 443, 'tls', CASE WHEN k = 1 THEN 'auth' ELSE 'data' END, 'discovered', 'own'
		FROM pqr.supplier s, generate_series(1, 8) k`)
	x(`INSERT INTO pqr.target (host, port, protocol) SELECT host, port, protocol FROM pqr.endpoint`)
	x(`INSERT INTO pqr.observation_state (target_id, class, majority, observed_at, confirmed_at)
		SELECT id, 'tls|hybrid', '{"summary": "X25519MLKEM768, TLS 1.3"}', now(), now() FROM pqr.target`)
	for _, ago := range []string{"2 days", "1 hour"} {
		x(`INSERT INTO pqr.rating_snapshot (id, tenant_id, supplier_id, body, sha256)
			SELECT ts.tenant_id || '/' || ts.supplier_id || '/' || $1, ts.tenant_id, ts.supplier_id, '{}', 'h' FROM pqr.tenant_supplier ts`, ago)
		x(`INSERT INTO pqr.rating (tenant_id, supplier_id, score, lo, hi, band, coverage, covered, applicable, s, neff, bits, method, profile,
			profile_hash, snapshot, triage_class, priority, as_of, computed_at)
			SELECT ts.tenant_id, ts.supplier_id, 40, 35, 45, 'D', 0.5, 15, 30, '[]', 4, 'b', '0.9.0', 'cnsa-aligned@0.9.0', 'h',
			  ts.tenant_id || '/' || ts.supplier_id || '/' || $1, 'T' || (abs(hashtext(ts.supplier_id::text)) % 5), 0.5,
			  now() - $1::interval, now() - $1::interval FROM pqr.tenant_supplier ts`, ago)
	}
	x(`ANALYZE`)
	t.Logf("seeded in %v", time.Since(start).Round(time.Millisecond))

	cfg := Config{BaseURL: baseURL, CSRFKey: []byte(strings.Repeat("c", 32)), TokenKey: []byte(strings.Repeat("t", 32)), Insecure: true}
	s, err := New(cfg, app, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, su: su, app: app, s: s, h: s.Handler(), markers: map[string][]string{}}
	var owner string
	if err := su.QueryRow(`INSERT INTO pqr.app_user (email, tenant_id, role) VALUES ('owner@b2.example', '00000000-0000-4000-8000-000000000002', 'owner')
		RETURNING id::text`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	var one string
	_ = su.QueryRow(`SELECT supplier_id::text FROM pqr.tenant_supplier WHERE tenant_id = '00000000-0000-4000-8000-000000000002' LIMIT 1`).Scan(&one)
	c := w.as(principal{name: "owner", group: "B2", user: owner, email: "owner@b2.example"})

	budget := raceSlowdown * 500 * time.Millisecond // generous for shared CI runners: locally each page takes under 40 ms
	if v := os.Getenv("PQR_PAGE_BUDGET_MS"); v != "" {
		if d, err := time.ParseDuration(v + "ms"); err == nil {
			budget = d
		}
	}
	for _, path := range []string{"/app/triage", "/app/suppliers", "/app/suppliers/" + one, "/app/triage?sort=score&dir=desc&class=T1"} {
		c.get(path) // warm
		t0 := time.Now()
		r := c.get(path)
		took := time.Since(t0)
		if r.code != http.StatusOK {
			t.Fatalf("%s: %d", path, r.code)
		}
		t.Logf("%-50s %v", path, took.Round(time.Millisecond))
		if took > budget {
			t.Errorf("%s took %v at 500 suppliers (budget %v)", path, took, budget)
		}
	}
	// Exactly this buyer's 500 rows, from the latest rating each.
	r := c.get("/app/triage")
	if n := strings.Count(r.body, `<tr><td title=`); n != 500 {
		t.Errorf("triage list shows %d suppliers, want 500", n)
	}

	// The plans, as the buyer: printed for review, and no sequential scan of
	// the rating table, the largest the pages read.
	tx, err := app.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	for _, q := range []string{
		`SELECT set_config('app.tenant_id', '00000000-0000-4000-8000-000000000002', true), set_config('app.role', 'owner', true)`,
	} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	rs, err := tx.Query(`EXPLAIN SELECT s.id FROM pqr.tenant_supplier ts JOIN pqr.supplier s ON s.id = ts.supplier_id
		JOIN LATERAL (SELECT * FROM pqr.rating r WHERE r.tenant_id = ts.tenant_id AND r.supplier_id = s.id ORDER BY computed_at DESC LIMIT 1) r ON true
		WHERE ts.tenant_id = '00000000-0000-4000-8000-000000000002'`)
	if err != nil {
		t.Fatal(err)
	}
	var plan []string
	for rs.Next() {
		var l string
		_ = rs.Scan(&l)
		plan = append(plan, l)
	}
	rs.Close()
	t.Logf("triage list plan:\n%s", strings.Join(plan, "\n"))
	if strings.Contains(strings.Join(plan, "\n"), "Seq Scan on rating") {
		t.Error("the triage list scans the whole rating table")
	}
}
