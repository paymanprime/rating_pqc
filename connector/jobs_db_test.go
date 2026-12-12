package connector

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/store/storetest"
	"github.com/paymanprime/rating_pqc/tenancy"
)

const (
	tA    = "00000000-0000-4000-8000-00000000000a"
	tB    = "00000000-0000-4000-8000-00000000000b"
	userA = "00000000-0000-4000-8000-0000000000a1"
)

// TestJobs is a whole pass through the database (X-09): an owner's
// connector, 60 vendors on a simulated instance (three hidden by access
// controls), suppliers matched by domain, the rest to review; ratings and
// open actions written once; a newer rating and an answered request change
// only what changed; a person's decisions stick; a vendor the instance
// rejects is parked; a disabled connector does nothing.
func TestJobs(t *testing.T) {
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	ctx := context.Background()
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	x(`INSERT INTO pqr.tenant (id, name) VALUES ($1, 'Alpha'), ($2, 'Beta')`, tA, tB)
	x(`INSERT INTO pqr.app_user (id, tenant_id, email, role) VALUES ($1, $2, 'owner@alpha.example', 'owner')`, userA, tA)
	x(`INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) VALUES ($1, 'connector', true, 'test')`, tA)
	sup := func(i int) string { return fmt.Sprintf("00000000-0000-4000-8000-0000000c%04d", i) }
	for i := 0; i < 50; i++ {
		x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, $2, $3)`, sup(i), fmt.Sprintf("Supplier %d", i), fmt.Sprintf("s%d.example", i))
		if i < 45 { // A monitors 45 of them
			x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ($1, $2, 1)`, tA, sup(i))
		}
	}
	rate := func(i int, band string, at time.Time, findings string) {
		snap := fmt.Sprintf("snap-%d-%d", i, at.UnixNano())
		x(`INSERT INTO pqr.rating_snapshot (id, tenant_id, supplier_id, body, sha256) VALUES ($1, $2, $3, '{}', 'h')`, snap, tA, sup(i))
		x(`INSERT INTO pqr.rating (tenant_id, supplier_id, score, lo, hi, band, coverage, covered, applicable, s, neff, bits, method, profile,
			profile_hash, snapshot, triage_class, priority, as_of, computed_at, findings)
			VALUES ($1, $2, 41.5, 35, 44, $3, 0.8, 8, 10, '[]', 4, 'b', '1.1.0', 'cnsa-aligned@1.1.0', 'h', $4, 'T2', 0.5, $5, $5, $6)`,
			tA, sup(i), band, snap, at, findings)
	}
	t0 := time.Date(2027, 9, 3, 9, 0, 0, 0, time.UTC)
	for i := 0; i < 40; i++ { // 40 rated, each with one finding
		rate(i, "D", t0, fmt.Sprintf(`[{"code": "ROLE", "ref": "login.s%d.example:443"}]`, i))
	}
	x(`INSERT INTO pqr.campaign (tenant_id, supplier_id, tier, from_name, contact_email, send_at, due_at, created_by, sent_at)
		VALUES ($1, $2, 1, 'Alpha', 'it@s3.example', now(), now() + interval '30 days', $3, now())`, tA, sup(3), userA)

	// The instance: 60 vendors; 0-44 are A's suppliers' sites, 45-49 are
	// suppliers A does not monitor, 50-54 share no domain, 55-59 are on two.
	f := &fakeSN{tables: map[string]map[string]map[string]any{"core_company": {}}, hidden: map[string]bool{}}
	for i := 0; i < 60; i++ {
		id := fmt.Sprintf("v%04d", i)
		site := fmt.Sprintf("https://www.s%d.example/about", i)
		switch {
		case i >= 55:
			site = "https://shared.example"
		case i >= 50:
			site = fmt.Sprintf("https://other%d.example", i)
		}
		f.tables["core_company"][id] = map[string]any{"sys_id": id, "name": fmt.Sprintf("Vendor %d", i), "website": site, "vendor": "true"}
	}
	f.hidden["v0005"], f.hidden["v0017"], f.hidden["v0052"] = true, true, true
	mux := http.NewServeMux()
	tokens := 0
	mux.HandleFunc("/oauth_token.do", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_id") != "pqr-oauth" || r.Form.Get("client_secret") != "the-client-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		tokens++
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "test-token", "token_type": "Bearer", "expires_in": 1800})
	})
	mux.Handle("/api/", f)
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	base := srv.URL

	key := SealKey([]byte("0123456789abcdef0123456789abcdef"))
	const conn = "00000000-0000-4000-8000-0000000cc001"
	sealed, err := Seal(key, tA, conn, "the-client-secret")
	if err != nil {
		t.Fatal(err)
	}
	// The owner sets it up (row security: only A's owner may).
	err = tenancy.Tx(ctx, app, tenancy.Principal{Tenant: tA, User: userA, Role: tenancy.Owner, Actor: "user:" + userA}, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO pqr.connector (id, tenant_id, platform, base_url, client_id, secret, created_by) VALUES ($1, $2, 'servicenow', $3, 'pqr-oauth', $4, $5)`,
			conn, tA, base, sealed, userA)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	now := t0.Add(time.Hour)
	var slept []time.Duration
	j := &Jobs{DB: app, Key: key, HTTP: srv.Client(), Now: func() time.Time { return now }, Sleep: func(d time.Duration) { slept = append(slept, d) }}

	// The schedule queues one pass per period; Enqueue one now.
	if err := j.Schedule(ctx); err != nil {
		t.Fatal(err)
	}
	if err := j.Schedule(ctx); err != nil {
		t.Fatal(err)
	}
	var queued int
	if err := su.QueryRow(`SELECT count(*) FROM job WHERE kind = $1`, KindSync).Scan(&queued); err != nil || queued != 1 {
		t.Fatalf("queued %d %v", queued, err)
	}

	res, err := j.Sync(ctx, conn, tA)
	if err != nil || res.Err != nil {
		t.Fatalf("%v %v", err, res.Err)
	}
	scores, issues := len(f.tables["sn_vdr_risk_asmt_security_score"]), len(f.tables["sn_vdr_risk_asmt_issue"])
	t.Logf("first pass: read %d of the platform's %d; %d matched, %d to review; %d written (%d score records, %d issues); %d writes, %d token",
		res.Read, res.Total, res.Matched, res.Review, res.Written, scores, issues, f.writes, tokens)
	// 57 visible; 45 of A's suppliers' sites less 2 hidden = 43 matched; 40
	// rated less 2 hidden = 38 written; review: 45-49 (not on A's list), 50,
	// 51, 53, 54 and 55-59.
	if res.Read != 57 || res.Total != 60 || res.Matched != 43 || res.Review != 14 || res.Written != 38 || scores != 38 || issues != 39 || tokens != 1 {
		t.Errorf("first pass %+v", res)
	}
	var st struct {
		read, total, matched, review, written int
		lastErr                               string
	}
	if err := su.QueryRow(`SELECT vendors_read, vendors_total, matched, review, written, last_error FROM pqr.connector WHERE id = $1`, conn).
		Scan(&st.read, &st.total, &st.matched, &st.review, &st.written, &st.lastErr); err != nil || st.read != 57 || st.written != 38 || st.lastErr != "" {
		t.Errorf("recorded %+v %v", st, err)
	}

	// Again: nothing changed, nothing written.
	w0 := f.writes
	if res, err := j.Sync(ctx, conn, tA); err != nil || res.Written != 0 || f.writes != w0 {
		t.Errorf("second pass wrote %d (%+v %v)", f.writes-w0, res, err)
	}

	// A newer rating for S1 (finding gone), and S3's request answered.
	rate(1, "C", t0.Add(30*time.Minute), `[]`)
	x(`UPDATE pqr.campaign SET submitted_at = now() WHERE supplier_id = $1`, sup(3))
	res, err = j.Sync(ctx, conn, tA)
	if err != nil || res.Written != 2 {
		t.Fatalf("third pass %+v %v", res, err)
	}
	row := func(table, vendor string, key string) map[string]any {
		for _, r := range f.tables[table] {
			if r["vendor"] == vendor && (key == "" || r["u_pqr_key"] == key) {
				return r
			}
		}
		return nil
	}
	if r := row("sn_vdr_risk_asmt_security_score", "v0001", ""); r == nil || r["rating"] != "C" {
		t.Errorf("v0001 score %v", r)
	}
	closedS1 := ActionKey(sup(1), Item{Kind: "finding", Code: "ROLE", Ref: "login.s1.example:443"})
	if r := row("sn_vdr_risk_asmt_issue", "v0001", closedS1); r == nil || r["state"] != "closed" || r["short_description"] == "" {
		t.Errorf("v0001's finding not closed: %v", r)
	}
	campaignS3 := ActionKey(sup(3), Item{Kind: "campaign", Code: "evidence-request"})
	if r := row("sn_vdr_risk_asmt_issue", "v0003", campaignS3); r == nil || r["state"] != "closed" {
		t.Errorf("v0003's request not closed: %v", r)
	}
	if len(f.tables["sn_vdr_risk_asmt_score"]) != 0 || len(f.tables["sn_vdr_risk_asmt_security_score"]) != 38 {
		t.Error("a record was duplicated")
	}

	// A person decides two vendors in review: one is A's supplier 2 (a
	// rated one), the other is ignored. A decision for a supplier not on A's
	// list is refused by row security.
	owner := tenancy.Principal{Tenant: tA, User: userA, Role: tenancy.Owner, Actor: "user:" + userA}
	err = tenancy.Tx(ctx, app, owner, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE pqr.connector_vendor SET state = 'matched', supplier_id = $2, matched_by = 'person' WHERE connector_id = $1 AND vendor_id = 'v0050'`, conn, sup(2)); err != nil {
			return err
		}
		_, err := tx.Exec(`UPDATE pqr.connector_vendor SET state = 'ignored' WHERE connector_id = $1 AND vendor_id = 'v0051'`, conn)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	err = tenancy.Tx(ctx, app, owner, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE pqr.connector_vendor SET state = 'matched', supplier_id = $2, matched_by = 'person' WHERE connector_id = $1 AND vendor_id = 'v0053'`, conn, sup(47))
		return err
	})
	if err == nil {
		t.Error("an owner matched a vendor to a supplier not on the tenant's list")
	}
	// The instance now rejects one vendor's writes: it is parked; the pass
	// goes on.
	f.reject = "v0002"
	rate(2, "B", t0.Add(40*time.Minute), `[]`)
	rate(4, "B", t0.Add(40*time.Minute), `[]`)
	res, err = j.Sync(ctx, conn, tA)
	if err != nil || res.Err != nil {
		t.Fatalf("fourth pass %+v %v", res, err)
	}
	var state, errText string
	_ = su.QueryRow(`SELECT state, error FROM pqr.connector_vendor WHERE connector_id = $1 AND vendor_id = 'v0002'`, conn).Scan(&state, &errText)
	if state != "parked" || !strings.Contains(errText, "HTTP 400") || res.Parked != 1 {
		t.Errorf("v0002: %s %q; %+v", state, errText, res)
	}
	if r := row("sn_vdr_risk_asmt_security_score", "v0050", ""); r == nil {
		t.Error("the person's match was not written")
	}
	if r := row("sn_vdr_risk_asmt_security_score", "v0004", ""); r == nil || r["rating"] != "B" {
		t.Errorf("v0004 after the parked vendor: %v", r)
	}
	_ = su.QueryRow(`SELECT state FROM pqr.connector_vendor WHERE connector_id = $1 AND vendor_id = 'v0051'`, conn).Scan(&state)
	if state != "ignored" {
		t.Errorf("the person's ignore did not stick: %s", state)
	}

	// The credentials are refused: the pass stops and says so; no vendor is
	// parked for it.
	x(`UPDATE pqr.connector SET client_id = 'revoked' WHERE id = $1`, conn)
	res, err = j.Sync(ctx, conn, tA)
	if err != nil || res.Err == nil {
		t.Fatalf("revoked: %+v %v", res, err)
	}
	_ = su.QueryRow(`SELECT last_error FROM pqr.connector WHERE id = $1`, conn).Scan(&errText)
	if !strings.Contains(errText, "refused the client credentials") || strings.Contains(errText, "the-client-secret") {
		t.Errorf("last error %q", errText)
	}

	// Disabled: the queued pass does nothing; the schedule queues nothing.
	x(`UPDATE pqr.connector SET disabled_at = now(), client_id = 'pqr-oauth' WHERE id = $1`, conn)
	w0 = f.writes
	if res, err := j.Sync(ctx, conn, tA); err != nil || res.Read != 0 || f.writes != w0 {
		t.Errorf("disabled: %+v %v", res, err)
	}
	now = now.Add(time.Hour)
	if err := j.Schedule(ctx); err != nil {
		t.Fatal(err)
	}
	if err := su.QueryRow(`SELECT count(*) FROM job WHERE kind = $1`, KindSync).Scan(&queued); err != nil || queued != 1 {
		t.Errorf("a disabled connector was queued: %d %v", queued, err)
	}

	// The tenant's flag off: a queued pass does nothing.
	x(`UPDATE pqr.connector SET disabled_at = NULL WHERE id = $1`, conn)
	x(`UPDATE pqr.tenant_flag SET enabled = false WHERE tenant_id = $1 AND flag = 'connector'`, tA)
	if res, err := j.Sync(ctx, conn, tA); err != nil || res.Read != 0 || f.writes != w0 {
		t.Errorf("flag off: %+v %v", res, err)
	}

	// The job: its arguments, and the switch.
	off := &Jobs{DB: app, Key: key, HTTP: srv.Client(), On: func(context.Context) (bool, error) { return false, nil }}
	if err := off.run(ctx, nil, jobq.Job{Args: json.RawMessage(`{"connector":"` + conn + `","tenant":"` + tA + `"}`)}); err != nil {
		t.Error(err)
	}
	if err := j.run(ctx, nil, jobq.Job{Args: json.RawMessage(`{`)}); err == nil {
		t.Error("bad arguments accepted")
	}
	_ = slept
}
