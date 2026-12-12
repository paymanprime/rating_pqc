package platform

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/store/storetest"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// The world of the access tests: three suppliers, each with two graded
// items that rely on a document (a1, a2), one graded item with no
// document, one still queued; a public endpoint, one it declared, and one
// a buyer attributed to it; two platforms and a disabled third.
type world struct {
	su, app   *sql.DB
	suppliers []string
	platforms []string
	graded    map[string][]string // supplier -> graded items
	byDoc     map[string][]string // a1 of a supplier -> graded items relying on it
	a1, a2    map[string]string   // supplier -> its documents
	queued    map[string]string
	public    map[string][]string // supplier -> its public and declared hosts
	buyerHost map[string]string
	contact   map[string]string // supplier -> a contact user
}

func uuidN(prefix string, i int) string { return fmt.Sprintf("%s-0000-4000-8000-%012d", prefix, i) }

func newWorld(t *testing.T) *world {
	t.Helper()
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	w := &world{su: su, app: app, graded: map[string][]string{}, byDoc: map[string][]string{}, a1: map[string]string{}, a2: map[string]string{},
		queued: map[string]string{}, public: map[string][]string{}, buyerHost: map[string]string{}, contact: map[string]string{}}
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	tenant := "7e000000-0000-4000-8000-000000000001"
	x(`INSERT INTO pqr.tenant (id, name) VALUES ($1, 'Bank')`, tenant)
	n := 0
	for i := 1; i <= 3; i++ {
		s := uuidN("50000000", i)
		w.suppliers = append(w.suppliers, s)
		x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, $2, $3)`, s, fmt.Sprintf("Supplier %d", i), fmt.Sprintf("s%d.example", i))
		x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ($1, $2, 1)`, tenant, s)
		w.contact[s] = uuidN("c0000000", i)
		x(`INSERT INTO pqr.app_user (id, email, supplier_id, role) VALUES ($1, $2, $3, 'supplier')`, w.contact[s], fmt.Sprintf("it@s%d.example", i), s)
		for _, d := range []string{"a1", "a2"} {
			n++
			id := uuidN("a0000000", n)
			x(`INSERT INTO pqr.artefact (id, supplier_id, filename, state, pages, sha256) VALUES ($1, $2, $3, 'converted', 2, 'abc')`, id, s, d+".pdf")
			if d == "a1" {
				w.a1[s] = id
			} else {
				w.a2[s] = id
			}
		}
		for k, doc := range []string{w.a1[s], w.a2[s], "", "queued"} {
			n++
			ans, q := uuidN("d0000000", n), uuidN("e0000000", n)
			x(`INSERT INTO pqr.answer (id, supplier_id, question_id, body, status) VALUES ($1, $2, $3, 'x', 'submitted')`, ans, s, fmt.Sprintf("Q%d", k))
			switch doc {
			case "queued":
				x(`INSERT INTO pqr.grade_queue (id, supplier_id, answer_id, question_id) VALUES ($1, $2, $3, 'Q3')`, q, s, ans)
				w.queued[s] = q
			default:
				x(`INSERT INTO pqr.grade_queue (id, supplier_id, answer_id, artefact_id, question_id, state, rubric, grade, graded_at, graded_by)
					VALUES ($1, $2, $3, NULLIF($4, '')::uuid, $5, 'graded', 1, 2, now() - make_interval(mins => $6), 'C')`, q, s, ans, doc, fmt.Sprintf("Q%d", k), n)
				w.graded[s] = append(w.graded[s], q)
				if doc == w.a1[s] {
					w.byDoc[s] = append(w.byDoc[s], q)
				}
			}
		}
		for _, e := range []struct{ host, source, attr, tenant string }{
			{fmt.Sprintf("api.s%d.example", i), "discovered", "own", ""},
			{fmt.Sprintf("sso.s%d.example", i), "supplier", "own", ""},
			{fmt.Sprintf("legacy.s%d.example", i), "buyer", "declared", tenant},
		} {
			x(`INSERT INTO pqr.endpoint (supplier_id, tenant_id, host, port, protocol, source, attribution) VALUES ($1, NULLIF($2, '')::uuid, $3, 443, 'tls', $4, $5)`,
				s, e.tenant, e.host, e.source, e.attr)
			x(`INSERT INTO pqr.target (host, port, protocol) VALUES ($1, 443, 'tls')`, e.host)
			x(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome, class) SELECT id, 'us-east-1', 'P1a', now(), 'ok', 'hybrid' FROM pqr.target WHERE host = $1`, e.host)
			x(`INSERT INTO pqr.observation_state (target_id, class, observed_at) SELECT id, 'hybrid', now() FROM pqr.target WHERE host = $1`, e.host)
			if e.tenant == "" {
				w.public[s] = append(w.public[s], e.host)
			} else {
				w.buyerHost[s] = e.host
			}
		}
	}
	for i, name := range []string{"RatingPlatform", "RiskPlatform", "Disabled"} {
		p := uuidN("90000000", i+1)
		x(`INSERT INTO pqr.platform (id, name, stripe_customer, created_by, disabled_at) VALUES ($1, $2, $3, 'test', CASE WHEN $4 THEN now() END)`,
			p, name, fmt.Sprintf("cus_P%d", i+1), name == "Disabled")
		w.platforms = append(w.platforms, p)
	}
	return w
}

// view is what one platform sees.
type view struct {
	suppliers, evidence, documents, hosts, grants []string
}

func (v view) String() string {
	return fmt.Sprintf("suppliers %v evidence %v documents %v hosts %v grants %v", v.suppliers, v.evidence, v.documents, v.hosts, v.grants)
}

func strs(t *testing.T, tx *sql.Tx, q string) []string {
	t.Helper()
	rs, err := tx.Query(q)
	if err != nil {
		t.Fatalf("%v: %s", err, q)
	}
	defer rs.Close()
	var out []string
	for rs.Next() {
		var s string
		if err := rs.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// look reads, in tx, what platform p sees, then returns tx to the owner.
func look(t *testing.T, tx *sql.Tx, p string) view {
	t.Helper()
	if _, err := tx.Exec(`SET LOCAL ROLE pqr_platform`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`SELECT set_config('app.platform_id', $1, true)`, p); err != nil {
		t.Fatal(err)
	}
	v := view{
		suppliers: strs(t, tx, `SELECT id::text FROM pqr.supplier`),
		evidence:  strs(t, tx, `SELECT id::text FROM pqr.grade_queue`),
		documents: strs(t, tx, `SELECT id::text FROM pqr.artefact`),
		hosts: strs(t, tx, `SELECT t.host FROM pqr.target t JOIN pqr.observation o ON o.target_id = t.id
			JOIN pqr.observation_state s ON s.target_id = t.id`),
		grants: strs(t, tx, `SELECT id::text FROM pqr.platform_grant`),
	}
	if hs := strs(t, tx, `SELECT host FROM pqr.endpoint`); strings.Join(hs, ",") != strings.Join(v.hosts, ",") {
		t.Fatalf("endpoints %v but observed hosts %v", hs, v.hosts)
	}
	if _, err := tx.Exec(`RESET ROLE`); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestAccess is Table "Access tests" of the plan (D-1, X-04), with the
// tables the database really has.
func TestAccess(t *testing.T) {
	w := newWorld(t)
	S1, S2, S3 := w.suppliers[0], w.suppliers[1], w.suppliers[2]
	P1, P2, P3 := w.platforms[0], w.platforms[1], w.platforms[2]
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := w.su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	grant := func(s, p, art string) {
		x(`INSERT INTO pqr.platform_grant (supplier_id, platform_id, artefact_id, granted_by) VALUES ($1, $2, NULLIF($3, '')::uuid, $4)`, s, p, art, w.contact[s])
	}
	grant(S1, P1, "")
	grant(S2, P1, w.a1[S2])
	grant(S3, P2, "")
	grant(S3, P3, "") // a disabled platform's grant covers nothing
	see := func(p string) view {
		tx, err := w.su.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback() //nolint:errcheck
		return look(t, tx, p)
	}
	v := see(P1)
	want := append(append([]string{}, w.graded[S1]...), w.byDoc[S2]...)
	sort.Strings(want)
	if strings.Join(v.evidence, ",") != strings.Join(want, ",") {
		t.Errorf("P1's evidence %v, want S1's graded and S2's items on a1 %v", v.evidence, want)
	}
	if strings.Join(v.documents, ",") != w.a1[S2] {
		t.Errorf("P1's documents %v: only the one a grant names", v.documents)
	}
	if strings.Join(v.hosts, ",") != strings.Join(w.public[S1], ",") {
		t.Errorf("P1 observes %v, want S1's public and declared endpoints %v", v.hosts, w.public[S1])
	}
	if len(v.grants) != 2 || len(v.suppliers) != 2 {
		t.Errorf("P1: %v", v)
	}
	if v := see(P3); len(v.evidence)+len(v.suppliers)+len(v.hosts)+len(v.documents) != 0 {
		t.Errorf("a disabled platform sees %v", v)
	}
	if v := see(""); len(v.evidence)+len(v.suppliers)+len(v.hosts)+len(v.documents)+len(v.grants) != 0 {
		t.Errorf("no platform set: %v", v)
	}
	// Never: buyers' attributions, the buyer's list, answers, ratings,
	// anyone's users, usage.
	tx, _ := w.su.Begin()
	look(t, tx, P1)
	tx.Exec(`SET LOCAL ROLE pqr_platform`)                        //nolint:errcheck
	tx.Exec(`SELECT set_config('app.platform_id', $1, true)`, P1) //nolint:errcheck
	for _, q := range []string{
		`SELECT count(*) FROM pqr.tenant_supplier`, `SELECT count(*) FROM pqr.answer`, `SELECT count(*) FROM pqr.rating`,
		`SELECT count(*) FROM pqr.app_user`, `SELECT count(*) FROM pqr.platform_usage`, `SELECT count(*) FROM pqr.platform_key`,
		`SELECT passage FROM pqr.grade_queue`, `SELECT tenant_id FROM pqr.endpoint`, `SELECT count(*) FROM pqr.release_grant`,
		`SELECT count(*) FROM pqr.custom_profile`, `SELECT count(*) FROM pqr.tenant`,
	} {
		if _, err := tx.Exec(`SAVEPOINT q`); err != nil {
			t.Fatal(err)
		}
		var n sql.NullInt64
		err := tx.QueryRow(q).Scan(&n)
		if err == nil && n.Int64 != 0 {
			t.Errorf("the platform role read %s: %d", q, n.Int64)
		}
		if err == nil && !strings.Contains(q, "count(*)") {
			t.Errorf("the platform role read a column it should not: %s", q)
		}
		tx.Exec(`ROLLBACK TO SAVEPOINT q`) //nolint:errcheck
	}
	// ... and writes nothing.
	for _, q := range []string{
		`INSERT INTO pqr.grade_queue (supplier_id, answer_id, question_id) SELECT supplier_id, answer_id, 'X' FROM pqr.grade_queue LIMIT 1`,
		`UPDATE pqr.platform_grant SET revoked_at = NULL`,
		`INSERT INTO pqr.platform_grant (supplier_id, platform_id, granted_by) VALUES ('` + S2 + `', '` + P1 + `', gen_random_uuid())`,
		`SELECT * FROM pqr.platform_usage_cut('` + P1 + `')`,
		`SELECT pqr.platform_add('x', '', '', 'x')`,
		`UPDATE pqr.platform_usage SET records = 0`,
	} {
		tx.Exec(`SAVEPOINT q`) //nolint:errcheck
		if res, err := tx.Exec(q); err == nil {
			n, _ := res.RowsAffected()
			if n > 0 || strings.HasPrefix(q, "SELECT") || strings.HasPrefix(q, "INSERT") {
				t.Errorf("the platform role was allowed: %s", q)
			}
		}
		tx.Exec(`ROLLBACK TO SAVEPOINT q`) //nolint:errcheck
	}
	tx.Rollback() //nolint:errcheck

	// S1 revokes in its portal: P1's next query sees nothing of S1.
	err := tenancy.Tx(context.Background(), w.app, tenancy.Principal{Supplier: S1, User: w.contact[S1], Role: tenancy.Supplier, Actor: "user:it"}, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE pqr.platform_grant SET revoked_at = now(), revoked_by = $2 WHERE supplier_id = $1 AND revoked_at IS NULL`, S1, w.contact[S1])
		if n, _ := res.RowsAffected(); err == nil && n != 1 {
			return fmt.Errorf("revoked %d", n)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	v = see(P1)
	for _, e := range v.evidence {
		for _, s1 := range w.graded[S1] {
			if e == s1 {
				t.Error("after S1 revoked, P1 still sees its evidence")
			}
		}
	}
	if len(v.hosts) != 0 {
		t.Errorf("after S1 revoked, P1 still observes %v", v.hosts)
	}
	// A supplier grants only its own documents, as itself; another supplier
	// cannot revoke or see its grants.
	err = tenancy.Tx(context.Background(), w.app, tenancy.Principal{Supplier: S2, User: w.contact[S2], Role: tenancy.Supplier, Actor: "user:it"}, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO pqr.platform_grant (supplier_id, platform_id, artefact_id, granted_by) VALUES ($1, $2, $3, $4)`, S2, P2, w.a1[S3], w.contact[S2])
		return err
	})
	if err == nil {
		t.Error("S2 granted S3's document")
	}
	err = tenancy.Tx(context.Background(), w.app, tenancy.Principal{Supplier: S2, User: w.contact[S2], Role: tenancy.Supplier, Actor: "user:it"}, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM pqr.platform_grant WHERE supplier_id <> $1`, S2).Scan(&n); err != nil || n != 0 {
			return fmt.Errorf("S2 sees %d other grants (%v)", n, err)
		}
		res, err := tx.Exec(`UPDATE pqr.platform_grant SET revoked_at = now(), revoked_by = $1 WHERE supplier_id = $2`, w.contact[S2], S3)
		if n, _ := res.RowsAffected(); err == nil && n != 0 {
			return fmt.Errorf("S2 revoked S3's grant")
		}
		return nil
	})
	if err != nil {
		t.Error(err)
	}
	// A revoked grant stays revoked, and a grant never changes.
	if _, err := w.su.Exec(`UPDATE pqr.platform_grant SET revoked_at = NULL, revoked_by = NULL WHERE supplier_id = $1`, S1); err == nil {
		t.Error("a revoked grant was reinstated")
	}
	if _, err := w.su.Exec(`UPDATE pqr.platform_grant SET artefact_id = NULL WHERE supplier_id = $1`, S2); err == nil {
		t.Error("a grant's scope was widened")
	}
}

// TestEveryGrant: every combination of none, all, one document and
// revoked, for three suppliers and two platforms (4^6 = 4,096 combinations,
// 8,192 views), each view exactly as granted (X-04).
func TestEveryGrant(t *testing.T) {
	w := newWorld(t)
	states := []string{"none", "all", "one", "revoked"}
	start := time.Now()
	combos, bad := 0, 0
	cells := len(w.suppliers) * 2
	total := 1
	for i := 0; i < cells; i++ {
		total *= len(states)
	}
	for c := 0; c < total; c++ {
		st := make([]string, cells)
		k := c
		for i := range st {
			st[i] = states[k%len(states)]
			k /= len(states)
		}
		tx, err := w.su.Begin()
		if err != nil {
			t.Fatal(err)
		}
		for i, s := range st {
			sup, p := w.suppliers[i/2], w.platforms[i%2]
			switch s {
			case "all", "revoked":
				if _, err := tx.Exec(`INSERT INTO pqr.platform_grant (supplier_id, platform_id, granted_by, revoked_at, revoked_by)
					VALUES ($1, $2, $3, CASE WHEN $4 THEN now() END, CASE WHEN $4 THEN $3::uuid END)`, sup, p, w.contact[sup], s == "revoked"); err != nil {
					t.Fatal(err)
				}
			case "one":
				if _, err := tx.Exec(`INSERT INTO pqr.platform_grant (supplier_id, platform_id, artefact_id, granted_by) VALUES ($1, $2, $3, $4)`,
					sup, p, w.a1[sup], w.contact[sup]); err != nil {
					t.Fatal(err)
				}
			}
		}
		for pi := 0; pi < 2; pi++ {
			var want view
			for si, sup := range w.suppliers {
				switch st[si*2+pi] {
				case "all":
					want.suppliers = append(want.suppliers, sup)
					want.evidence = append(want.evidence, w.graded[sup]...)
					want.hosts = append(want.hosts, w.public[sup]...)
				case "one":
					want.suppliers = append(want.suppliers, sup)
					want.evidence = append(want.evidence, w.byDoc[sup]...)
					want.documents = append(want.documents, w.a1[sup])
				}
			}
			for _, l := range [][]string{want.suppliers, want.evidence, want.hosts, want.documents} {
				sort.Strings(l)
			}
			got := look(t, tx, w.platforms[pi])
			got.grants = nil
			if got.String() != want.String() {
				bad++
				if bad < 5 {
					t.Errorf("states %v, platform %d:\n got  %v\n want %v", st, pi+1, got, want)
				}
			}
		}
		tx.Rollback() //nolint:errcheck
		combos++
	}
	t.Logf("%d combinations, %d views, %d wrong, in %v", combos, 2*combos, bad, time.Since(start).Round(time.Millisecond))
	if bad > 0 {
		t.Fatalf("%d views differ from their grants", bad)
	}
}
