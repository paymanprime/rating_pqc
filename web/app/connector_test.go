package app

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/connector"
)

// TestConnectorSettings: an owner sets the connector up; the secret is
// sealed (never stored or shown in the clear) and survives a change that
// leaves it blank; bad addresses and mappings are refused; a vendor in
// review is matched to a supplier on the list, ignored, or put back; only
// suppliers on the list may be chosen; a pass is queued on demand; turning
// off and on is recorded.
func TestConnectorSettings(t *testing.T) {
	w := newWorld(t)
	owner, analyst := w.as(w.person("uAo")), w.as(w.person("uAa"))
	tenantA := w.tenant[gA]
	// From scratch: the seeded world's connector for Alpha goes.
	if _, err := w.su.Exec(`DELETE FROM pqr.connector WHERE tenant_id = $1`, tenantA); err != nil {
		t.Fatal(err)
	}
	post := func(c *client, path string, form url.Values) int {
		f := url.Values{} // a copy: the client adds its own CSRF token
		for k, v := range form {
			f[k] = v
		}
		return c.post(path, f).code
	}
	form := url.Values{"base_url": {"https://Acme.service-now.com/"}, "client_id": {"pqr-oauth"}, "client_secret": {"s3cret-value"}}
	if code := post(analyst, "/app/settings/connector", form); code != http.StatusForbidden {
		t.Errorf("an analyst set the connector up: %d", code)
	}
	if code := post(owner, "/app/settings/connector", form); code != 303 {
		t.Fatalf("create: %d", code)
	}
	var id, base, secretText string
	var sealed []byte
	if err := w.su.QueryRow(`SELECT id::text, base_url, secret, encode(secret, 'escape') FROM pqr.connector WHERE tenant_id = $1`, tenantA).
		Scan(&id, &base, &sealed, &secretText); err != nil {
		t.Fatal(err)
	}
	if base != "https://acme.service-now.com" || strings.Contains(secretText, "s3cret") {
		t.Fatalf("stored %s %q", base, secretText)
	}
	key := w.s.connectorKey()
	if got, err := connector.Open(key, tenantA, id, sealed); err != nil || got != "s3cret-value" {
		t.Fatalf("open: %q %v", got, err)
	}
	page := owner.get("/app/settings/connector").body
	if strings.Contains(page, "s3cret") || !strings.Contains(page, "https://acme.service-now.com") || !strings.Contains(page, "sn_vdr_risk_asmt_security_score") {
		t.Error("the page shows the secret, or not the set-up")
	}
	// A change without a secret keeps it; a mapping change is kept.
	form = url.Values{"base_url": {"https://acme.service-now.com"}, "client_id": {"pqr-oauth-2"}, "score_table": {"u_pqr_score"}, "score_band": {"u_grade"}}
	if code := post(owner, "/app/settings/connector", form); code != 303 {
		t.Fatalf("change: %d", code)
	}
	var mapping string
	_ = w.su.QueryRow(`SELECT secret, mapping::text FROM pqr.connector WHERE id = $1`, id).Scan(&sealed, &mapping)
	if got, _ := connector.Open(key, tenantA, id, sealed); got != "s3cret-value" || !strings.Contains(mapping, `"u_pqr_score"`) || !strings.Contains(mapping, `"u_grade"`) {
		t.Errorf("after change: %q %s", got, mapping)
	}
	for _, bad := range []url.Values{
		{"base_url": {"http://acme.service-now.com"}, "client_id": {"x"}},
		{"base_url": {"https://acme.service-now.com/path"}, "client_id": {"x"}},
		{"base_url": {"https://acme.service-now.com"}, "client_id": {"x y"}},
		{"base_url": {"https://acme.service-now.com"}, "client_id": {"x"}, "vendor_query": {"vendor=true^NQactive=true"}},
		{"base_url": {"https://acme.service-now.com"}, "client_id": {"x"}, "vendor_ref": {"vendor^x"}},
		{"base_url": {"https://acme.service-now.com"}, "client_id": {"x"}, "source": {"pqr^x"}},
	} {
		if code := post(owner, "/app/settings/connector", bad); code != 400 {
			t.Errorf("accepted %v: %d", bad, code)
		}
	}
	// Vendors the worker could not match.
	if _, err := w.su.Exec(`INSERT INTO pqr.connector_vendor (connector_id, tenant_id, vendor_id, name, website, state)
		VALUES ($1, $2, 'v0001', 'Payroll Ltd', 'https://payroll-ltd.example', 'review'), ($1, $2, 'v0002', 'Shared', 'https://cdn.example', 'review')`, id, tenantA); err != nil {
		t.Fatal(err)
	}
	page = owner.get("/app/settings/connector").body
	if !strings.Contains(page, "Payroll Ltd") || !strings.Contains(page, "Vendors to match") {
		t.Error("the review queue is not shown")
	}
	onList, offList := w.sup[gSA], w.sup[gSB] // A monitors Acmepay, not Ledgerline
	if code := post(owner, "/app/settings/connector/vendors/v0001", url.Values{"supplier": {offList}}); code != 400 {
		t.Errorf("a supplier not on the list was accepted: %d", code)
	}
	if code := post(owner, "/app/settings/connector/vendors/v0001", url.Values{"supplier": {onList}}); code != 303 {
		t.Errorf("match: %d", code)
	}
	if code := post(owner, "/app/settings/connector/vendors/v0002", url.Values{"supplier": {"ignore"}}); code != 303 {
		t.Errorf("ignore: %d", code)
	}
	if code := post(owner, "/app/settings/connector/vendors/v9999", url.Values{"supplier": {"ignore"}}); code != 404 {
		t.Errorf("unknown vendor: %d", code)
	}
	if code := post(owner, "/app/settings/connector/vendors/v0001^x", url.Values{"supplier": {"ignore"}}); code != 404 {
		t.Errorf("malformed vendor: %d", code)
	}
	var s1, s2, by string
	_ = w.su.QueryRow(`SELECT state || ':' || coalesce(supplier_id::text, ''), matched_by FROM pqr.connector_vendor WHERE connector_id = $1 AND vendor_id = 'v0001'`, id).Scan(&s1, &by)
	_ = w.su.QueryRow(`SELECT state FROM pqr.connector_vendor WHERE connector_id = $1 AND vendor_id = 'v0002'`, id).Scan(&s2)
	if s1 != "matched:"+onList || by != "person" || s2 != "ignored" {
		t.Errorf("decisions %s %s %s", s1, by, s2)
	}
	if code := post(owner, "/app/settings/connector/vendors/v0002", url.Values{"supplier": {"review"}}); code != 303 {
		t.Errorf("undo: %d", code)
	}
	// A pass on demand, at most one a minute.
	for i := 0; i < 2; i++ {
		if code := post(owner, "/app/settings/connector/sync", nil); code != 303 {
			t.Fatalf("sync: %d", code)
		}
	}
	var queued int
	_ = w.su.QueryRow(`SELECT count(*) FROM job WHERE kind = $1`, connector.KindSync).Scan(&queued)
	if queued != 1 {
		t.Errorf("queued %d passes", queued)
	}
	// Off, then on; each recorded.
	if code := post(owner, "/app/settings/connector/disable", nil); code != 303 {
		t.Fatal(code)
	}
	if code := post(owner, "/app/settings/connector/sync", nil); code != 400 {
		t.Errorf("a pass was queued while off: %d", code)
	}
	if code := post(owner, "/app/settings/connector/disable", url.Values{"on": {"1"}}); code != 303 {
		t.Fatal(code)
	}
	var audits int
	_ = w.su.QueryRow(`SELECT count(*) FROM pqr.audit_log WHERE action LIKE 'connector.%' AND tenant_id = $1`, tenantA).Scan(&audits)
	if audits != 7 { // create, change, two decisions and an undo, off, on
		t.Errorf("%d audit entries", audits)
	}
}
