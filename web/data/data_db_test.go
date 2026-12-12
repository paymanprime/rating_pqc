package data

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/platform"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

const (
	tBank = "7e000000-0000-4000-8000-000000000001"
	s1    = "51000000-0000-4000-8000-000000000001"
	s2    = "52000000-0000-4000-8000-000000000002"
	p1    = "9a000000-0000-4000-8000-000000000001"
	p2    = "9a000000-0000-4000-8000-000000000002"
	doc1  = "a1000000-0000-4000-8000-000000000001"
	doc2  = "a2000000-0000-4000-8000-000000000002"
	cont1 = "c1000000-0000-4000-8000-000000000001"
)

type pages map[string][]byte

func (p pages) Get(_ context.Context, k string) ([]byte, error) {
	if b, ok := p[k]; ok {
		return b, nil
	}
	return nil, fmt.Errorf("no %s", k)
}

type fixture struct {
	su, app *sql.DB
	srv     *httptest.Server
	key1    string
	key2    string
	now     time.Time
}

func setup(t *testing.T) *fixture {
	t.Helper()
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	x(`INSERT INTO pqr.tenant (id, name) VALUES ($1, 'Bank')`, tBank)
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'Payroll', 'payroll.example'), ($2, 'Ledger', 'ledger.example')`, s1, s2)
	x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ($1, $2, 1), ($1, $3, 1)`, tBank, s1, s2)
	x(`INSERT INTO pqr.app_user (id, email, supplier_id, role) VALUES ($1, 'it@payroll.example', $2, 'supplier')`, cont1, s1)
	x(`INSERT INTO pqr.artefact (id, supplier_id, filename, state, pages, sha256, detected_type) VALUES
		($1, $3, 'roadmap.pdf', 'converted', 2, 'h1', 'application/pdf'), ($2, $4, 'ledger.pdf', 'converted', 1, 'h2', 'application/pdf')`, doc1, doc2, s1, s2)
	// Payroll: 5 graded items (2 on its roadmap), one queued; Ledger: 2 graded.
	for i := 0; i < 8; i++ {
		sup, doc, state := s1, "", "graded"
		switch {
		case i < 2:
			doc = doc1
		case i == 5:
			state = "queued"
		case i >= 6:
			sup = s2
			doc = doc2
		}
		ans := fmt.Sprintf("d0000000-0000-4000-8000-%012d", i)
		x(`INSERT INTO pqr.answer (id, supplier_id, question_id, body, status) VALUES ($1, $2, $3, 'secret answer text', 'submitted')`, ans, sup, fmt.Sprintf("Q%d", i))
		if state == "queued" {
			x(`INSERT INTO pqr.grade_queue (supplier_id, answer_id, question_id) VALUES ($1, $2, 'Q5')`, sup, ans)
			continue
		}
		x(`INSERT INTO pqr.grade_queue (id, supplier_id, answer_id, artefact_id, question_id, state, rubric, grade, graded_at, graded_by, passage)
			VALUES ($1, $2, $3, NULLIF($4, '')::uuid, $5, 'graded', 0.5, 2, now() - make_interval(hours => $6), 'C', 'PRIVATE-PASSAGE')`,
			fmt.Sprintf("e0000000-0000-4000-8000-%012d", i), sup, ans, doc, fmt.Sprintf("Q%d", i), 10-i)
	}
	for _, e := range []struct{ sup, host, source, tenant string }{
		{s1, "api.payroll.example", "discovered", ""}, {s1, "sso.payroll.example", "supplier", ""}, {s1, "legacy.payroll.example", "buyer", tBank},
		{s2, "api.ledger.example", "discovered", ""},
	} {
		attr := "own"
		if e.tenant != "" {
			attr = "declared"
		}
		x(`INSERT INTO pqr.endpoint (supplier_id, tenant_id, host, port, protocol, source, attribution) VALUES ($1, NULLIF($2, '')::uuid, $3, 443, 'tls', $4, $5)`,
			e.sup, e.tenant, e.host, e.source, attr)
		x(`INSERT INTO pqr.target (host, port, protocol) VALUES ($1, 443, 'tls')`, e.host)
		for h := 0; h < 3; h++ {
			x(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome, class, detail) SELECT id, 'us-east-1', 'P1a', now() - make_interval(days => $2), 'ok', 'hybrid', '{"group":"X25519MLKEM768"}'
				FROM pqr.target WHERE host = $1`, e.host, h*20)
		}
		x(`INSERT INTO pqr.observation_state (target_id, class, observed_at) SELECT id, 'hybrid', now() - interval '1 hour' FROM pqr.target WHERE host = $1`, e.host)
	}
	x(`INSERT INTO pqr.platform (id, name, stripe_customer, created_by) VALUES ($1, 'RatingCo', 'cus_RATING', 't'), ($2, 'RiskCo', 'cus_RISK', 't')`, p1, p2)
	f := &fixture{su: su, app: app, now: time.Now()}
	for i, p := range []string{p1, p2} {
		k, err := platform.NewKey()
		if err != nil {
			t.Fatal(err)
		}
		x(`INSERT INTO pqr.platform_key (id, platform_id, secret_sha256, created_by) VALUES ($1, $2, $3, 't')`, k.ID, p, k.Hash[:])
		if i == 0 {
			f.key1 = k.Token
		} else {
			f.key2 = k.Token
		}
	}
	// Payroll licenses RatingCo to everything; Ledger licenses RiskCo to its document.
	x(`INSERT INTO pqr.platform_grant (supplier_id, platform_id, granted_by, granted_at) VALUES ($1, $2, $3, now() - interval '2 hours')`, s1, p1, cont1)
	x(`INSERT INTO pqr.platform_grant (supplier_id, platform_id, artefact_id, granted_by) VALUES ($1, $2, $3, gen_random_uuid())`, s2, p2, doc2)
	s := &Server{DB: app, Pages: pages{evidence.PageKey(doc2, 1): []byte("\x89PNG-LEDGER-PAGE")}, Now: func() time.Time { return f.now }}
	f.srv = httptest.NewServer(s.Handler())
	t.Cleanup(f.srv.Close)
	return f
}

type answer struct {
	code int
	body string
	hdr  http.Header
}

func (f *fixture) get(t *testing.T, key, path string, hdr ...string) answer {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.srv.URL+path, nil)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return answer{resp.StatusCode, string(b), resp.Header}
}

func decode[T any](t *testing.T, a answer) Page[T] {
	t.Helper()
	var p Page[T]
	if a.code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", a.code, a.body)
	}
	if err := json.Unmarshal([]byte(a.body), &p); err != nil {
		t.Fatalf("%v: %s", err, a.body)
	}
	return p
}

// TestDataAPI: what each platform reads, page by page; the feeds; the
// documents; and what never leaves.
func TestDataAPI(t *testing.T) {
	f := setup(t)
	Rate, Burst = 1000, 1000
	defer func() { Rate, Burst = 10, 20 }()
	if a := f.get(t, "", "/data/v1/suppliers"); a.code != http.StatusUnauthorized || a.hdr.Get("WWW-Authenticate") == "" {
		t.Errorf("no key: %d", a.code)
	}
	if a := f.get(t, "pqd_0123456789abcdef01234567_"+strings.Repeat("A", 43), "/data/v1/suppliers"); a.code != http.StatusUnauthorized {
		t.Errorf("an unknown key: %d", a.code)
	}
	if a := f.get(t, f.key1[:len(f.key1)-1]+"B", "/data/v1/suppliers"); a.code != http.StatusUnauthorized {
		t.Errorf("a key with the wrong secret: %d", a.code)
	}

	sup := decode[Supplier](t, f.get(t, f.key1, "/data/v1/suppliers"))
	if len(sup.Data) != 1 || sup.Data[0].ID != s1 || sup.Data[0].Scope != "all" || sup.Method == "" || sup.Profile == "" {
		t.Fatalf("RatingCo's suppliers: %+v", sup)
	}
	sup2 := decode[Supplier](t, f.get(t, f.key2, "/data/v1/suppliers"))
	if len(sup2.Data) != 1 || sup2.Data[0].Scope != "documents" || len(sup2.Data[0].Documents) != 1 || sup2.Data[0].Documents[0] != doc2 {
		t.Fatalf("RiskCo's suppliers: %+v", sup2)
	}

	// Evidence in pages of two: Payroll's five graded items, in order.
	var ev []Evidence
	cur := ""
	for pages := 0; ; pages++ {
		p := decode[Evidence](t, f.get(t, f.key1, "/data/v1/suppliers/"+s1+"/evidence?limit=2&cursor="+cur))
		ev = append(ev, p.Data...)
		if p.NextCursor == "" || pages > 5 {
			break
		}
		cur = p.NextCursor
	}
	if len(ev) != 5 {
		t.Fatalf("%d graded items through paging", len(ev))
	}
	for i := 1; i < len(ev); i++ {
		if ev[i].GradedAt.Before(ev[i-1].GradedAt) {
			t.Error("pages out of order")
		}
	}
	if ev[0].Grade != "E2" || ev[0].Rubric != 0.5 || ev[0].Method == "" || ev[0].Document != nil {
		t.Errorf("an item: %+v (an all-evidence grant names no document)", ev[0])
	}
	// RiskCo: Ledger's two items on the licensed document, with the document named.
	ev2 := decode[Evidence](t, f.get(t, f.key2, "/data/v1/suppliers/"+s2+"/evidence"))
	if len(ev2.Data) != 2 || ev2.Data[0].Document == nil || *ev2.Data[0].Document != doc2 {
		t.Errorf("RiskCo's evidence: %+v", ev2.Data)
	}
	if a := f.get(t, f.key2, "/data/v1/suppliers/"+s1+"/evidence"); a.code != http.StatusNotFound {
		t.Errorf("RiskCo read Payroll's evidence: %d", a.code)
	}

	// Observations: the public and declared endpoints, never the buyer's.
	ob := decode[Observation](t, f.get(t, f.key1, "/data/v1/suppliers/"+s1+"/observations"))
	if len(ob.Data) != 4 { // two endpoints, two observations each in the last 30 days
		t.Errorf("%d observations in 30 days", len(ob.Data))
	}
	all := decode[Observation](t, f.get(t, f.key1, "/data/v1/suppliers/"+s1+"/observations?since=2000-01-01T00:00:00Z"))
	for _, o := range all.Data {
		if strings.HasPrefix(o.Host, "legacy.") {
			t.Error("an endpoint a buyer attributed was observed by a platform")
		}
	}
	if len(all.Data) != 6 {
		t.Errorf("%d observations since 2000", len(all.Data))
	}
	if ob2 := decode[Observation](t, f.get(t, f.key2, "/data/v1/suppliers/"+s2+"/observations")); len(ob2.Data) != 0 {
		t.Error("a document's licence showed observations")
	}

	// Documents: only under a grant that names them.
	if a := f.get(t, f.key1, "/data/v1/artefacts/"+doc1); a.code != http.StatusNotFound {
		t.Errorf("an all-evidence grant served the document: %d", a.code)
	}
	a := f.get(t, f.key2, "/data/v1/artefacts/"+doc2)
	if a.code != http.StatusOK || !strings.Contains(a.body, "ledger.pdf") {
		t.Fatalf("the licensed document: %d %s", a.code, a.body)
	}
	if a := f.get(t, f.key2, "/data/v1/artefacts/"+doc2+"/pages/1"); a.code != http.StatusOK || a.body != "\x89PNG-LEDGER-PAGE" || a.hdr.Get("Content-Type") != "image/png" {
		t.Errorf("the page: %d %q", a.code, a.body)
	}
	if a := f.get(t, f.key2, "/data/v1/artefacts/"+doc2+"/pages/2"); a.code != http.StatusNotFound {
		t.Errorf("a page past the end: %d", a.code)
	}

	// What never leaves: answers' text, the passage relied on, buyers.
	for _, b := range []string{sup.Data[0].Name, a.body} {
		for _, secret := range []string{"secret answer text", "PRIVATE-PASSAGE", "Bank", tBank, "legacy.payroll"} {
			if strings.Contains(b, secret) {
				t.Errorf("%q left in a response", secret)
			}
		}
	}

	// Changes: the grant, Payroll's grades, its endpoints' observations; a
	// new grade appears after the cursor.
	ch := decode[Change](t, f.get(t, f.key1, "/data/v1/changes"))
	kinds := map[string]int{}
	for _, c := range ch.Data {
		kinds[c.Kind]++
	}
	if kinds["grant"] != 1 || kinds["evidence"] != 5 || kinds["observation"] != 2 || ch.NextCursor == "" {
		t.Fatalf("changes: %v (%d)", kinds, len(ch.Data))
	}
	if _, err := f.su.Exec(`UPDATE pqr.grade_queue SET state = 'graded', rubric = 1, grade = 1, graded_at = now(), graded_by = 'C' WHERE supplier_id = $1 AND state = 'queued'`, s1); err != nil {
		t.Fatal(err)
	}
	ch2 := decode[Change](t, f.get(t, f.key1, "/data/v1/changes?cursor="+ch.NextCursor))
	if len(ch2.Data) != 1 || ch2.Data[0].Kind != "evidence" {
		t.Errorf("changes after the cursor: %+v", ch2.Data)
	}
	if ch3 := decode[Change](t, f.get(t, f.key1, "/data/v1/changes?cursor="+ch2.NextCursor)); len(ch3.Data) != 0 || ch3.NextCursor != ch2.NextCursor {
		t.Errorf("nothing new, yet %+v", ch3)
	}

	// Payroll revokes: the next request sees nothing, and the feed says
	// what to delete.
	rv := decode[Revocation](t, f.get(t, f.key1, "/data/v1/revocations"))
	if len(rv.Data) != 0 {
		t.Fatal("revocations before any")
	}
	if _, err := f.su.Exec(`UPDATE pqr.platform_grant SET revoked_at = now(), revoked_by = $2 WHERE supplier_id = $1`, s1, cont1); err != nil {
		t.Fatal(err)
	}
	if a := f.get(t, f.key1, "/data/v1/suppliers/"+s1+"/evidence"); a.code != http.StatusNotFound {
		t.Errorf("after the revocation: %d", a.code)
	}
	rv = decode[Revocation](t, f.get(t, f.key1, "/data/v1/revocations"))
	if len(rv.Data) != 1 || rv.Data[0].Supplier != s1 || rv.Data[0].Scope != "all" {
		t.Errorf("revocations: %+v", rv.Data)
	}
	if rv2 := decode[Revocation](t, f.get(t, f.key2, "/data/v1/revocations")); len(rv2.Data) != 0 {
		t.Error("RiskCo sees RatingCo's revocations")
	}
	if a := f.get(t, f.key1, "/data/v1/changes?cursor=garbage!"); a.code != http.StatusBadRequest {
		t.Errorf("a forged cursor: %d", a.code)
	}
}

// TestMeteredOnce: a request is metered once by its Idempotency-Key; a
// failed request is not metered; the limit answers 429 with Retry-After.
func TestMeteredOnce(t *testing.T) {
	f := setup(t)
	count := func() (n, records int) {
		if err := f.su.QueryRow(`SELECT count(*), coalesce(sum(records), 0) FROM pqr.platform_usage WHERE platform_id = $1`, p1).Scan(&n, &records); err != nil {
			t.Fatal(err)
		}
		return
	}
	a := f.get(t, f.key1, "/data/v1/suppliers/"+s1+"/evidence", "Idempotency-Key", "sync-2028-02-01:evidence:1")
	if a.code != 200 || a.hdr.Get("Request-Id") != "sync-2028-02-01:evidence:1" {
		t.Fatalf("%d %v", a.code, a.hdr)
	}
	again := f.get(t, f.key1, "/data/v1/suppliers/"+s1+"/evidence", "Idempotency-Key", "sync-2028-02-01:evidence:1")
	if again.hdr.Get("Idempotent-Replayed") != "true" {
		t.Error("a retry was not recognised")
	}
	if n, r := count(); n != 1 || r != 5 {
		t.Errorf("after a retry: %d requests, %d records", n, r)
	}
	f.get(t, f.key1, "/data/v1/suppliers/"+s2+"/evidence") // 404: not metered
	b := f.get(t, f.key1, "/data/v1/suppliers")            // no key: we make one
	if !strings.HasPrefix(b.hdr.Get("Request-Id"), "pqr-") {
		t.Errorf("our request ID %q", b.hdr.Get("Request-Id"))
	}
	if n, r := count(); n != 2 || r != 6 {
		t.Errorf("%d requests, %d records", n, r)
	}
	limited := 0
	for i := 0; i < 40; i++ {
		if a := f.get(t, f.key1, "/data/v1/suppliers"); a.code == http.StatusTooManyRequests {
			limited++
			if a.hdr.Get("Retry-After") == "" {
				t.Error("429 without Retry-After")
			}
		}
	}
	if limited == 0 {
		t.Error("40 requests at once were never limited")
	}
	// A revoked key, and a disabled platform's, stop at once.
	if _, err := f.su.Exec(`UPDATE pqr.platform_key SET revoked_at = now() WHERE platform_id = $1`, p2); err != nil {
		t.Fatal(err)
	}
	if a := f.get(t, f.key2, "/data/v1/suppliers"); a.code != http.StatusUnauthorized {
		t.Errorf("a revoked key: %d", a.code)
	}
	if _, err := f.su.Exec(`UPDATE pqr.platform SET disabled_at = now() WHERE id = $1`, p1); err != nil {
		t.Fatal(err)
	}
	if a := f.get(t, f.key1, "/data/v1/suppliers"); a.code != http.StatusUnauthorized {
		t.Errorf("a disabled platform: %d", a.code)
	}
}
