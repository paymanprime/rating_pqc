package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/region"
	"github.com/paymanprime/rating_pqc/store/storetest"
	"github.com/paymanprime/rating_pqc/web/api/apiauth"
)

// The specification and the route table describe the same API.
func TestSpecMatchesRoutes(t *testing.T) {
	var spec struct {
		OpenAPI string                                       `json:"openapi"`
		Paths   map[string]map[string]map[string]any         `json:"paths"`
		Hooks   map[string]map[string]map[string]any         `json:"webhooks"`
		Comp    struct{ Schemas map[string]json.RawMessage } `json:"components"`
	}
	if err := json.Unmarshal(Spec, &spec); err != nil {
		t.Fatal(err)
	}
	if spec.OpenAPI != "3.1.0" {
		t.Errorf("openapi %q", spec.OpenAPI)
	}
	s := &Server{}
	seen := map[string]bool{}
	ops := map[string]bool{}
	for _, rt := range s.Routes() {
		op, ok := spec.Paths[rt.Path][strings.ToLower(rt.Method)]
		if !ok {
			t.Errorf("%s %s is not in the specification", rt.Method, rt.Path)
			continue
		}
		seen[rt.Method+" "+rt.Path] = true
		if op["operationId"] != rt.Op {
			t.Errorf("%s %s: operationId %v, want %s", rt.Method, rt.Path, op["operationId"], rt.Op)
		}
		if rt.Scope != "" && op["x-scope"] != rt.Scope {
			t.Errorf("%s %s: x-scope %v, want %s", rt.Method, rt.Path, op["x-scope"], rt.Scope)
		}
		if strings.Contains(rt.Path, "{id}") {
			ps, _ := op["parameters"].([]any)
			if len(ps) == 0 {
				t.Errorf("%s %s: no id parameter", rt.Method, rt.Path)
			}
		}
		if ops[rt.Op] {
			t.Errorf("operationId %s twice", rt.Op)
		}
		ops[rt.Op] = true
	}
	for p, ms := range spec.Paths {
		for m := range ms {
			if !seen[strings.ToUpper(m)+" "+p] {
				t.Errorf("%s %s is specified but not served", m, p)
			}
		}
	}
	for _, e := range []string{"rating.changed", "triage.changed", "dispute.updated", "event.published"} {
		if _, ok := spec.Hooks[e]; !ok {
			t.Errorf("webhook %s is not specified", e)
		}
	}
	// Every $ref resolves.
	for _, ref := range strings.Split(string(Spec), `"$ref": "#/components/schemas/`)[1:] {
		name := ref[:strings.Index(ref, `"`)]
		if _, ok := spec.Comp.Schemas[name]; !ok {
			t.Errorf("$ref to a missing schema %s", name)
		}
	}
}

const (
	tA, tB     = "aaaaaaaa-0000-4000-8000-000000000001", "bbbbbbbb-0000-4000-8000-000000000002"
	sA, sB, sX = "5a5a5a5a-0000-4000-8000-000000000001", "5b5b5b5b-0000-4000-8000-000000000002", "5c5c5c5c-0000-4000-8000-000000000003"
	uA, uB, uR = "aaaaaaaa-1111-4000-8000-000000000001", "bbbbbbbb-1111-4000-8000-000000000002", "aaaaaaaa-1111-4000-8000-000000000003"
)

type world struct {
	t     *testing.T
	su    *sql.DB
	srv   *httptest.Server
	cfg   *Server
	keys  map[string]string
	packs map[string][]byte
}

func newWorld(t *testing.T) *world {
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	w := &world{t: t, su: su, keys: map[string]string{}, packs: map[string][]byte{}}
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	x(`INSERT INTO pqr.tenant (id, name) VALUES ($1, 'Alpha Bank'), ($2, 'Beta Insurer')`, tA, tB)
	for _, tn := range []string{tA, tB} {
		for _, f := range []string{"api", "ratings", "exports"} {
			x(`INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) VALUES ($1, $2, true, 't')`, tn, f)
		}
	}
	x(`INSERT INTO pqr.app_user (id, email, tenant_id, role) VALUES ($1, 'owner@alpha.example', $2, 'owner'), ($3, 'owner@beta.example', $4, 'owner'),
		($5, 'left@alpha.example', $2, 'analyst')`, uA, tA, uB, tB, uR)
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'ALPHA-ONLY Payroll', 'payroll.example'), ($2, 'BETA-ONLY Ledger', 'ledger.example'),
		($3, 'Shared Mail', 'mail.example')`, sA, sB, sX)
	x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier, label) VALUES ($1, $2, 1, ''), ($1, $3, 2, 'alpha-mail'), ($4, $5, 1, ''), ($4, $3, 3, 'BETA-LABEL')`,
		tA, sA, sX, tB, sB)
	x(`INSERT INTO pqr.rating_snapshot (id, tenant_id, supplier_id, body, sha256) VALUES ('snA', $1, $2, '{}', 'h1'), ('snB', $3, $4, '{}', 'h2')`, tA, sA, tB, sB)
	x(`INSERT INTO pqr.rating (tenant_id, supplier_id, score, lo, hi, band, coverage, covered, applicable, s, neff, bits, method, profile, profile_hash,
		snapshot, triage_class, triage_reason, priority, as_of, findings) VALUES
		($1, $2, 61.5, 55, 66, 'C', 0.8, 8, 10, '[]', 3, 'b', '1.0.0', 'cnsa-aligned@1.0.0', 'h', 'snA', 'T1', 'ALPHA-REASON', 0.7, now(),
		  '[{"code": "DATED", "ref": "api.payroll.example:443/tls", "detail": "chrome-p256-ca"}]'),
		($3, $4, 20, 15, 25, 'E', 0.5, 5, 10, '[]', 2, 'b', '1.0.0', 'cnsa-aligned@1.0.0', 'h', 'snB', 'T0', 'BETA-REASON', 0.9, now(), '[]')`, tA, sA, tB, sB)
	mk := func(name, tenant, user string, scopes []string, expires, revoked any) {
		tok, k, err := apiauth.NewKey("us", tenant, scopes, time.Hour, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		x(`INSERT INTO pqr.api_key (id, tenant_id, name, scopes, secret_sha256, created_by, expires_at, revoked_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			k.ID, tenant, name, "{"+strings.Join(scopes, ",")+"}", k.Hash[:], user, expires, revoked)
		w.keys[name] = tok
	}
	mk("aRead", tA, uA, []string{"read"}, nil, nil)
	mk("aWrite", tA, uA, []string{"write"}, nil, nil)
	mk("bWrite", tB, uB, []string{"read", "write"}, nil, nil)
	mk("aRevoked", tA, uA, []string{"write"}, nil, time.Now())
	mk("aExpired", tA, uA, []string{"write"}, time.Now().Add(-time.Minute), nil)
	mk("aLeft", tA, uR, []string{"write"}, nil, nil)
	x(`UPDATE pqr.app_user SET removed_at = now() WHERE id = $1`, uR)
	srv := &Server{DB: app, Bank: evidence.Default(), Region: region.Config{Local: "us", URLs: map[string]string{"us": "https://app.pqr.test", "eu": "https://eu.app.pqr.test"}}}
	w.cfg = srv
	srv.Packs = func(_ context.Context, k string) ([]byte, error) {
		if b, ok := w.packs[k]; ok {
			return b, nil
		}
		return nil, io.EOF
	}
	w.srv = httptest.NewServer(srv.Handler())
	t.Cleanup(w.srv.Close)
	return w
}

type resp struct {
	code int
	body string
	h    http.Header
}

func (w *world) do(key, method, path, ct, body string) resp {
	w.t.Helper()
	req, _ := http.NewRequest(method, w.srv.URL+path, strings.NewReader(body))
	if key != "" {
		tok := w.keys[key]
		if tok == "" {
			tok = key
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return resp{r.StatusCode, string(b), r.Header}
}

func (w *world) must(r resp, code int, has ...string) {
	w.t.Helper()
	if r.code != code {
		w.t.Errorf("status %d, want %d: %s", r.code, code, r.body)
		return
	}
	for _, h := range has {
		if !strings.Contains(r.body, h) {
			w.t.Errorf("no %q in %s", h, r.body)
		}
	}
}

func (w *world) count(q string, args ...any) int {
	var n int
	if err := w.su.QueryRow(q, args...).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// Keys: missing, malformed, altered, revoked, expired, or made by someone
// who has left: refused. A read key cannot write; the API flag turns it all
// off; the specification needs no key.
func TestKeys(t *testing.T) {
	w := newWorld(t)
	w.must(w.do("", "GET", "/api/v1/suppliers", "", ""), 401, "unauthorized")
	if r := w.do("", "GET", "/api/v1/suppliers", "", ""); !strings.HasPrefix(r.h.Get("WWW-Authenticate"), "Bearer") {
		t.Error("no WWW-Authenticate")
	}
	altered := w.keys["aRead"][:len(w.keys["aRead"])-3] + "AAA"
	for _, k := range []string{"pqr_nonsense", "pqr_0123456789abcdef01234567_" + strings.Repeat("A", 43), altered, "aRevoked", "aExpired", "aLeft"} {
		w.must(w.do(k, "GET", "/api/v1/suppliers", "", ""), 401)
	}
	w.must(w.do("aRead", "POST", "/api/v1/campaigns", "application/json", `{"campaigns": []}`), 403, "write scope")
	w.must(w.do("aRead", "GET", "/api/v1/suppliers", "", ""), 200, "ALPHA-ONLY Payroll")
	w.must(w.do("", "GET", "/api/v1/openapi.json", "", ""), 200, `"openapi": "3.1.0"`)
	if _, err := w.su.Exec(`UPDATE pqr.tenant_flag SET enabled = false WHERE tenant_id = $1 AND flag = 'api'`, tA); err != nil {
		t.Fatal(err)
	}
	w.must(w.do("aRead", "GET", "/api/v1/suppliers", "", ""), 403, "api_off")
	if n := w.count(`SELECT count(*) FROM pqr.api_key WHERE last_used_at IS NOT NULL`); n != 1 {
		t.Errorf("%d keys marked used", n)
	}
}

// Each buyer's key sees and changes only its own data.
func TestIsolation(t *testing.T) {
	w := newWorld(t)
	r := w.do("aRead", "GET", "/api/v1/suppliers", "", "")
	w.must(r, 200, "ALPHA-ONLY Payroll", "alpha-mail", `"band":"C"`, "ALPHA-REASON")
	for _, leak := range []string{"BETA", sB} {
		if strings.Contains(r.body, leak) {
			t.Errorf("Alpha's list shows %s", leak)
		}
	}
	w.must(w.do("aRead", "GET", "/api/v1/suppliers/"+sA+"/rating", "", ""), 200, `"triage_class":"T1"`, `"code":"DATED"`, `"as_of":"20`, `Z","computed_at"`)
	w.must(w.do("aRead", "GET", "/api/v1/suppliers/"+sX+"/rating", "", ""), 200, `"rated":false`, "alpha-mail")
	for _, p := range []string{"/api/v1/suppliers/" + sB + "/rating", "/api/v1/suppliers/" + sB + "/findings", "/api/v1/suppliers/not-a-uuid/rating",
		"/api/v1/suppliers/00000000-0000-4000-8000-000000000000/findings"} {
		r := w.do("aRead", "GET", p, "", "")
		w.must(r, 404, "not_found")
		if strings.Contains(r.body, "BETA") {
			t.Errorf("%s: %s", p, r.body)
		}
	}
	w.must(w.do("aRead", "GET", "/api/v1/suppliers/"+sA+"/findings", "", ""), 200, `"snapshot":"snA"`, `"snapshot_sha256":"h1"`,
		`"ref":"api.payroll.example:443/tls"`)
	// Declaring endpoints: on one's own supplier only.
	w.must(w.do("aWrite", "POST", "/api/v1/relationships/"+sA+"/endpoints", "application/json", `{"endpoints": ["sftp.payroll-pqr-test.com:22/ssh"]}`),
		201, `"protocol":"ssh"`)
	w.must(w.do("aWrite", "POST", "/api/v1/relationships/"+sB+"/endpoints", "application/json", `{"endpoints": ["x.ledger-pqr-test.com"]}`), 404)
	w.must(w.do("aWrite", "POST", "/api/v1/relationships/"+sA+"/endpoints", "application/json", `{"endpoints": ["a b"]}`), 422)
	w.must(w.do("aWrite", "POST", "/api/v1/relationships/"+sA+"/endpoints", "text/plain", `x`), 415)
	w.must(w.do("aWrite", "POST", "/api/v1/relationships/"+sA+"/endpoints", "application/json", `{"endpoints": [], "extra": 1}`), 400)
	if n := w.count(`SELECT count(*) FROM pqr.endpoint WHERE tenant_id = $1`, tA); n != 1 {
		t.Errorf("%d endpoints declared", n)
	}
	if n := w.count(`SELECT count(*) FROM pqr.endpoint WHERE supplier_id = $1`, sB); n != 0 {
		t.Error("an endpoint on Beta's supplier")
	}
	// Campaigns.
	day := time.Now().AddDate(0, 0, 3).Format("2006-01-02")
	w.must(w.do("aWrite", "POST", "/api/v1/campaigns", "application/json", `{"campaigns": [{"supplier": "`+sA+`", "email": "sec@payroll.example",
		"time_zone": "Europe/London", "date": "`+day+`"}]}`), 201, `"supplier":"`+sA+`"`)
	w.must(w.do("aWrite", "POST", "/api/v1/campaigns", "application/json", `{"campaigns": [{"supplier": "`+sB+`", "email": "x@ledger.example",
		"time_zone": "Europe/London", "date": "`+day+`"}]}`), 404, "not on your list")
	w.must(w.do("aWrite", "POST", "/api/v1/campaigns", "application/json", `{"campaigns": [{"supplier": "`+sA+`", "email": "x@payroll.example",
		"time_zone": "Mars/Base", "date": "`+day+`"}]}`), 422, "unknown time zone")
	if n := w.count(`SELECT count(*) FROM pqr.campaign`); n != 1 {
		t.Errorf("%d campaigns", n)
	}
	var actor string
	w.su.QueryRow(`SELECT actor FROM pqr.audit_log WHERE action = 'campaign.create'`).Scan(&actor) //nolint:errcheck
	if !strings.HasPrefix(actor, "api:") {
		t.Errorf("audit actor %q", actor)
	}
}

// Bulk import, as CSV or JSON, under its own lower limit.
func TestImport(t *testing.T) {
	w := newWorld(t)
	w.must(w.do("aWrite", "POST", "/api/v1/suppliers:import", "text/csv", evidence.TemplateCSV), 200, `"new":`)
	w.must(w.do("aWrite", "POST", "/api/v1/suppliers:import", "application/json",
		`{"suppliers": [{"name": "Newco", "domain": "newco-pqr.example.com", "tier": 2, "endpoints": ["api.newco-pqr.example.com"], "service": "software"}]}`),
		200, `"new":1`)
	w.must(w.do("aWrite", "POST", "/api/v1/suppliers:import", "application/xml", `<x/>`), 415)
	w.must(w.do("aRead", "POST", "/api/v1/suppliers:import", "text/csv", evidence.TemplateCSV), 403)
	if n := w.count(`SELECT count(*) FROM pqr.tenant_supplier WHERE tenant_id = $1`, tB); n != 2 {
		t.Errorf("Beta's list changed: %d", n)
	}
	// Five at once, then one a minute: the next is refused with a wait.
	var last resp
	for i := 0; i < 4; i++ {
		last = w.do("aWrite", "POST", "/api/v1/suppliers:import", "application/xml", `<x/>`)
	}
	w.must(last, 429, "rate_limited")
	if ra := last.h.Get("Retry-After"); ra == "" || ra == "0" {
		t.Errorf("Retry-After %q", ra)
	}
	// Beta's import is not limited by Alpha's.
	w.must(w.do("bWrite", "POST", "/api/v1/suppliers:import", "application/xml", `<x/>`), 415)
}

func TestPerKeyLimit(t *testing.T) {
	w := newWorld(t)
	old := PerKey
	PerKey = Bucket{Rate: 0.001, Burst: 3}
	defer func() { PerKey = old }()
	var codes []int
	for i := 0; i < 5; i++ {
		codes = append(codes, w.do("aRead", "GET", "/api/v1/suppliers", "", "").code)
	}
	if codes[2] != 200 || codes[3] != 429 || codes[4] != 429 {
		t.Errorf("%v", codes)
	}
	// Another key of the same tenant has its own bucket.
	w.must(w.do("aWrite", "GET", "/api/v1/suppliers", "", ""), 200)
}

// The regulator pack as of a date: queued by a write key, polled, then the
// bundle; another buyer's key sees none of it.
func TestRegulatorPack(t *testing.T) {
	w := newWorld(t)
	q := "/api/v1/exports/regulator-pack?as_of=2026-12-01"
	w.must(w.do("aRead", "GET", q, "", ""), 404, "write key may ask")
	r := w.do("aWrite", "GET", q, "", "")
	w.must(r, 202, `"status":"queued"`)
	loc := r.h.Get("Location")
	if !strings.HasPrefix(loc, "/api/v1/exports/") {
		t.Fatalf("Location %q", loc)
	}
	id := strings.TrimPrefix(loc, "/api/v1/exports/")
	if n := w.count(`SELECT count(*) FROM job WHERE kind = 'export_pack' AND key = $1`, id); n != 1 {
		t.Error("no build job")
	}
	w.must(w.do("aRead", "GET", q, "", ""), 202, id) // the same export, not a second
	w.must(w.do("aRead", "GET", loc, "", ""), 200, `"status":"queued"`)
	w.must(w.do("bWrite", "GET", loc, "", ""), 404)
	w.must(w.do("aRead", "GET", loc+"/pack.zip", "", ""), 404)
	if _, err := w.su.Exec(`UPDATE pqr.export SET state = 'ready', manifest_sha256 = 'ms', files = 17, ready_at = now() WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	w.packs["exports/"+tA+"/"+id+"/pack.zip"] = []byte("PK-ALPHA")
	r = w.do("aRead", "GET", q, "", "")
	w.must(r, 200, "PK-ALPHA")
	if r.h.Get("Content-Type") != "application/zip" || r.h.Get("PQR-Manifest-SHA256") != "ms" {
		t.Errorf("%v", r.h)
	}
	w.must(w.do("aRead", "GET", loc, "", ""), 200, `"download":"/api/v1/exports/`+id+`/pack.zip"`)
	w.must(w.do("aRead", "GET", loc+"/pack.zip", "", ""), 200, "PK-ALPHA")
	w.must(w.do("bWrite", "GET", loc+"/pack.zip", "", ""), 404)
	w.must(w.do("bWrite", "GET", q, "", ""), 202) // Beta's own pack, queued
	var tenants []string
	rs, _ := w.su.Query(`SELECT DISTINCT tenant_id::text FROM pqr.export`)
	for rs.Next() {
		var x string
		_ = rs.Scan(&x)
		tenants = append(tenants, x)
	}
	rs.Close()
	sort.Strings(tenants)
	if strings.Join(tenants, ",") != tA+","+tB {
		t.Errorf("%v", tenants)
	}
	w.must(w.do("aRead", "GET", "/api/v1/exports/regulator-pack?as_of=yesterday", "", ""), 400)
}
