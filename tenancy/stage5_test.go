package tenancy_test

// Stage 5's tables in the tenancy suite: identity providers (method 1.1),
// ratings previewed during a method's notice period, residency's inbox and
// moves, and the risk-platform connector.

import (
	"testing"

	"github.com/paymanprime/rating_pqc/tenancy"
)

func seedStage5(t *testing.T, e *env, x func(string, ...any), id func(string) string) {
	t.Helper()
	for _, i := range []struct{ name, sup, ten, url string }{
		{"idp_s1", S1, "", "https://login.payroll.example"}, {"idp_s1_A", S1, A, "https://idp.payroll.example/saml"},
		{"idp_s1_B", S1, B, "https://sso.payroll.example/realms/staff"}, {"idp_s3", S3, "", "https://auth.mailer.example"},
	} {
		kind, src := "oidc", "discovered"
		if i.ten != "" {
			src = "buyer"
		}
		if i.name == "idp_s1_A" {
			kind = "saml"
		}
		x(`INSERT INTO pqr.idp (id, supplier_id, tenant_id, kind, url, source) VALUES ($1, $2, NULLIF($3, '')::uuid, $4, $5, $6)`,
			id(i.name), i.sup, i.ten, kind, i.url, src)
	}
	x(`INSERT INTO pqr.obs_inbox (id) VALUES (gen_random_uuid())`)
	x(`INSERT INTO pqr.grading_week (week, pairs, pooled) VALUES ('2027-08-23', 12, true)`)
	x(`INSERT INTO pqr.tenant_move (tenant_id, to_region, by) VALUES ($1, 'eu', 'P')`, B)
	// Connectors: A's with two vendors, B's with one.
	x(`INSERT INTO pqr.connector (id, tenant_id, platform, base_url, client_id, secret, created_by) VALUES
		($1, $3, 'servicenow', 'https://a.service-now.com', 'a', decode(repeat('ab', 40), 'hex'), $5),
		($2, $4, 'servicenow', 'https://b.service-now.com', 'b', decode(repeat('cd', 40), 'hex'), $6)`, id("cn_A"), id("cn_B"), A, B, UA, UB)
	x(`INSERT INTO pqr.connector_vendor (connector_id, tenant_id, vendor_id, state, supplier_id, matched_by) VALUES
		($1, $3, 'v1', 'matched', $5, 'domain'), ($1, $3, 'v2', 'review', NULL, ''), ($2, $4, 'v1', 'review', NULL, '')`,
		e.ids["cn_A"], e.ids["cn_B"], A, B, S1)
	for _, r := range []struct{ ten, sup, snap string }{{A, S1, "snap-r_A_S1"}, {B, S3, "snap-r_B_S3"}} {
		x(`INSERT INTO pqr.rating_preview (tenant_id, supplier_id, method, score, lo, hi, band, bits, profile, profile_hash, snapshot, in_force_from)
			VALUES ($1, $2, '1.1.0', 38, 32, 41, 'E', 'b', 'cnsa-aligned@0.9.0', 'h', $3, now() + interval '20 days')`, r.ten, r.sup, r.snap)
	}
}

func (e *env) allowedStage5(pr principal, table string, r row, onList func(string) bool) bool {
	p := pr.p
	buyer := p.Tenant != "" && p.Supplier == ""
	contact := p.Role == tenancy.Supplier
	service := p.Role == tenancy.Service
	switch table {
	case "idp":
		return service || (buyer && (r["tenant_id"] == p.Tenant || (r["tenant_id"] == "" && onList(r["supplier_id"])))) ||
			(contact && r["tenant_id"] == "" && r["supplier_id"] == p.Supplier)
	case "obs_inbox":
		return service
	case "rating_preview":
		contacted := map[string]bool{A + S1: true}
		return (buyer && r["tenant_id"] == p.Tenant) || (contact && r["supplier_id"] == p.Supplier && contacted[r["tenant_id"]+p.Supplier])
	case "connector":
		return service || (r["tenant_id"] == p.Tenant && (p.Role == tenancy.Owner || p.Role == tenancy.System))
	case "connector_vendor":
		return r["tenant_id"] == p.Tenant && (p.Role == tenancy.Owner || p.Role == tenancy.System)
	case "grading_week":
		return service || pr.db == "grader"
	}
	return e.allowedStage6(pr, table, r, onList)
}

var wantStage5 = map[string]int{
	"A-owner/idp": 2, "B-owner/idp": 3, "worker-A/idp": 2, "S1-contact/idp": 1, "S2-contact/idp": 0, "service/idp": 4, "signer/idp": -1,
	"A-viewer/rating_preview": 1, "worker-A/rating_preview": 1, "S1-contact/rating_preview": 1, "B-owner/rating_preview": 1,
	"service/rating_preview": 0, "signer/rating_preview": -1,
	"service/obs_inbox": 1, "A-owner/obs_inbox": 0, "worker-A/obs_inbox": 0, "signer/obs_inbox": -1,
	"service/tenant_move": -1, "A-owner/tenant_move": -1, "worker-A/tenant_move": -1, // the owner's (admin) only
	"A-owner/connector": 1, "A-analyst/connector": 0, "A-viewer/connector": 0, "B-owner/connector": 1, "worker-A/connector": 1,
	"service/connector": 2, "S1-contact/connector": 0, "signer/connector": -1,
	"A-owner/connector_vendor": 2, "A-analyst/connector_vendor": 0, "B-owner/connector_vendor": 1, "worker-A/connector_vendor": 2,
	"service/connector_vendor": 0, "S1-contact/connector_vendor": 0, "signer/connector_vendor": -1,
	"service/grading_week": 1, "signer/grading_week": 1, "A-owner/grading_week": 0, "worker-A/grading_week": 0,
}

func (e *env) checkWritesStage5(t *testing.T, c *checker) {
	ownerA, viewerA, s1, worker, svc := principals[0], principals[2], principals[4], principals[6], principals[7]
	is1 := func(got string) bool { return got == "1" }
	// A buyer declares a provider for a supplier on its list, and only there;
	// a viewer cannot; discovery is the service's.
	for _, w := range []struct {
		pr   principal
		sup  string
		want bool
	}{{ownerA, S1, true}, {ownerA, S3, false}, {viewerA, S1, false}, {s1, S1, false}} {
		got := e.try(t, w.pr, `INSERT INTO pqr.idp (supplier_id, tenant_id, kind, url, source) VALUES ($1, $2, 'oidc', 'https://new.payroll.example', 'buyer')`,
			w.sup, w.pr.p.Tenant)
		c.ok(is1(got) == w.want, "%s declaring a provider for %s gave %s", w.pr.label, w.sup, got)
	}
	got := e.try(t, ownerA, `INSERT INTO pqr.idp (supplier_id, kind, url, source) VALUES ($1, 'oidc', 'https://x.payroll.example', 'discovered')`, S1)
	c.ok(!is1(got), "a buyer recorded a discovery: %s", got)
	got = e.try(t, svc, `INSERT INTO pqr.idp (supplier_id, kind, url, source) VALUES ($1, 'oidc', 'https://x.payroll.example', 'discovered')`, S1)
	c.ok(is1(got), "the service could not record a discovery: %s", got)
	got = e.try(t, ownerA, `UPDATE pqr.idp SET removed_at = now() WHERE id = $1`, e.ids["idp_s1_B"])
	c.ok(got == "0", "A removed B's provider: %s", got)
	got = e.try(t, ownerA, `UPDATE pqr.idp SET url = 'https://evil.example' WHERE id = $1`, e.ids["idp_s1_A"])
	c.ok(got == "denied", "A changed a provider's URL: %s", got)
	// The connector: owners set it up for their own tenant only; the worker
	// writes vendors for its own tenant's connector only; an owner decides
	// a vendor only for a supplier on the list.
	analystA := principals[1]
	for _, w := range []struct {
		pr   principal
		ten  string
		want bool
	}{{ownerA, A, false /* one per tenant: A has one */}, {analystA, A, false}, {ownerA, B, false}, {worker, A, false}} {
		got := e.try(t, w.pr, `INSERT INTO pqr.connector (tenant_id, platform, base_url, client_id, secret, created_by)
			VALUES ($1, 'servicenow', 'https://x.service-now.com', 'x', decode(repeat('ef', 40), 'hex'), $2)`, w.ten, w.pr.p.User)
		c.ok(is1(got) == w.want, "%s making a connector for %s gave %s", w.pr.label, w.ten, got)
	}
	got = e.try(t, ownerA, `UPDATE pqr.connector SET base_url = 'https://evil.example' WHERE id = $1`, e.ids["cn_B"])
	c.ok(got == "0", "A changed B's connector: %s", got)
	got = e.try(t, analystA, `UPDATE pqr.connector SET base_url = 'https://evil.example' WHERE id = $1`, e.ids["cn_A"])
	c.ok(got == "0", "A's analyst changed A's connector: %s", got)
	got = e.try(t, ownerA, `UPDATE pqr.connector SET tenant_id = $2 WHERE id = $1`, e.ids["cn_A"], B)
	c.ok(got == "denied", "A moved its connector to B: %s", got)
	got = e.try(t, ownerA, `UPDATE pqr.connector_vendor SET state = 'matched', supplier_id = $2, matched_by = 'person' WHERE connector_id = $1 AND vendor_id = 'v2'`,
		e.ids["cn_A"], S1)
	c.ok(is1(got), "A's owner could not match a vendor to a supplier on its list: %s", got)
	got = e.try(t, ownerA, `UPDATE pqr.connector_vendor SET state = 'matched', supplier_id = $2, matched_by = 'person' WHERE connector_id = $1 AND vendor_id = 'v2'`,
		e.ids["cn_A"], S3)
	c.ok(got == "denied", "A's owner matched a vendor to a supplier not on its list: %s", got)
	got = e.try(t, worker, `INSERT INTO pqr.connector_vendor (connector_id, tenant_id, vendor_id, state) VALUES ($1, $2, 'v9', 'review')`, e.ids["cn_B"], A)
	c.ok(got == "denied", "worker-A wrote a vendor under B's connector: %s", got)
	got = e.try(t, worker, `INSERT INTO pqr.connector_vendor (connector_id, tenant_id, vendor_id, state) VALUES ($1, $2, 'v9', 'review')`, e.ids["cn_A"], A)
	c.ok(is1(got), "worker-A could not write a vendor for A's connector: %s", got)
	got = e.try(t, svc, `UPDATE pqr.connector_vendor SET state = 'ignored'`)
	c.ok(got == "0", "the service changed vendors: %s", got)
	got = e.try(t, svc, `UPDATE pqr.connector SET last_error = 'x'`)
	c.ok(got == "0", "the service changed connectors: %s", got)

	// The weekly agreement is the worker's (the service) to write; the
	// signer reads it.
	signer := principals[9]
	for _, w := range []struct {
		pr   principal
		want bool
	}{{svc, true}, {signer, false}, {ownerA, false}, {worker, false}} {
		got := e.try(t, w.pr, `INSERT INTO pqr.grading_week (week, pairs) VALUES ('2027-08-30', 31)`)
		c.ok(is1(got) == w.want, "%s recording a week gave %s", w.pr.label, got)
	}

	// Previews are the worker's, for its own tenant.
	for _, w := range []struct {
		pr   principal
		want bool
	}{{worker, true}, {ownerA, false}, {svc, false}} {
		got := e.try(t, w.pr, `UPDATE pqr.rating_preview SET band = 'D' WHERE tenant_id = $1`, A)
		c.ok(is1(got) == w.want, "%s updating A's preview gave %s", w.pr.label, got)
	}
}
