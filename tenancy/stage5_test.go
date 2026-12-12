package tenancy_test

// Stage 5's tables in the tenancy suite: identity providers (method 1.1)
// and ratings previewed during a method's notice period.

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
	x(`INSERT INTO pqr.tenant_move (tenant_id, to_region, by) VALUES ($1, 'eu', 'P')`, B)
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
	}
	return false
}

var wantStage5 = map[string]int{
	"A-owner/idp": 2, "B-owner/idp": 3, "worker-A/idp": 2, "S1-contact/idp": 1, "S2-contact/idp": 0, "service/idp": 4, "signer/idp": -1,
	"A-viewer/rating_preview": 1, "worker-A/rating_preview": 1, "S1-contact/rating_preview": 1, "B-owner/rating_preview": 1,
	"service/rating_preview": 0, "signer/rating_preview": -1,
	"service/obs_inbox": 1, "A-owner/obs_inbox": 0, "worker-A/obs_inbox": 0, "signer/obs_inbox": -1,
	"service/tenant_move": -1, "A-owner/tenant_move": -1, "worker-A/tenant_move": -1, // the owner's (admin) only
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
	// Previews are the worker's, for its own tenant.
	for _, w := range []struct {
		pr   principal
		want bool
	}{{worker, true}, {ownerA, false}, {svc, false}} {
		got := e.try(t, w.pr, `UPDATE pqr.rating_preview SET band = 'D' WHERE tenant_id = $1`, A)
		c.ok(is1(got) == w.want, "%s updating A's preview gave %s", w.pr.label, got)
	}
}
