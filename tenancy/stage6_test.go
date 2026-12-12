package tenancy_test

// Stage 6's tables in the tenancy suite: custom profiles (the Enterprise
// tier), and the tables the later Stage 6 work adds.

import (
	"testing"

	"github.com/paymanprime/rating_pqc/tenancy"
)

var tablesStage6 = []string{"custom_profile", "audit_destination"}

func seedStage6(t *testing.T, e *env, x func(string, ...any), id func(string) string) {
	t.Helper()
	// A has an active profile (approved by a second owner) and a draft; B a draft.
	x(`INSERT INTO pqr.app_user (id, email, tenant_id, role) VALUES ('a0000000-0000-4000-8000-0000000000a9', 'owner2@a.example', $1, 'owner')`, A)
	for _, p := range []struct{ name, ten, short, state, author string }{
		{"cp_A1", A, "strict", "active", UA}, {"cp_A2", A, "draft", "draft", UA}, {"cp_B1", B, "strict", "draft", UB},
	} {
		x(`INSERT INTO pqr.custom_profile (id, tenant_id, name, version, base, body, hash, state, created_by, approved_by, preview, activated_at)
			VALUES ($1, $2::uuid, 'custom/' || $2::text || '/' || $3, '1.0.0', 'cnsa-aligned@0.9.0', '{"profile":"x"}', repeat('a', 64), $4, $5,
			  CASE WHEN $4 = 'active' THEN 'a0000000-0000-4000-8000-0000000000a9'::uuid END,
			  CASE WHEN $4 = 'active' THEN '{"tau":1}'::jsonb END, CASE WHEN $4 = 'active' THEN now() END)`,
			id(p.name), p.ten, p.short, p.state, p.author)
	}
	x(`INSERT INTO pqr.audit_destination (tenant_id, bucket, created_by) VALUES ($1, 'alpha-siem-bucket', $2)`, A, UA)
}

func (e *env) allowedStage6(pr principal, table string, r row, onList func(string) bool) bool {
	p := pr.p
	buyer := p.Tenant != "" && p.Supplier == ""
	switch table {
	case "custom_profile":
		return buyer && r["tenant_id"] == p.Tenant
	case "audit_destination":
		return buyer && r["tenant_id"] == p.Tenant && (p.Role == tenancy.Owner || p.Role == tenancy.System)
	}
	return false
}

var wantStage6 = map[string]int{
	"A-owner/custom_profile": 2, "A-viewer/custom_profile": 2, "worker-A/custom_profile": 2, "B-owner/custom_profile": 1,
	"S1-contact/custom_profile": 0, "service/custom_profile": 0, "signer/custom_profile": -1,
	"A-owner/audit_destination": 1, "A-viewer/audit_destination": 0, "worker-A/audit_destination": 1, "B-owner/audit_destination": 0,
	"service/audit_destination": 0, "S1-contact/audit_destination": 0, "signer/audit_destination": -1,
	"A-owner/app_user": 4, "A-viewer/app_user": 4, // the second owner who approved A's profile
}

func (e *env) checkWritesStage6(t *testing.T, c *checker) {
	ownerA, analystA, ownerB, worker := principals[0], principals[1], principals[3], principals[6]
	is1 := func(got string) bool { return got == "1" }
	ins := `INSERT INTO pqr.custom_profile (tenant_id, name, version, base, body, hash, state, created_by)
		VALUES ($1::uuid, 'custom/' || $1::text || '/new', '1.0.0', 'cnsa-aligned@0.9.0', '{}', repeat('b', 64), 'draft', $2)`
	// Owners make profiles for their own tenant only, as themselves.
	c.ok(is1(e.try(t, ownerA, ins, A, UA)), "A's owner could not save a profile")
	c.ok(e.try(t, ownerA, ins, B, UA) == "denied", "A's owner saved a profile in B")
	c.ok(e.try(t, ownerA, ins, A, UB) == "denied", "A's owner saved a profile as someone else")
	c.ok(e.try(t, analystA, ins, A, UAan) == "denied", "A's analyst saved a profile")
	// A profile named for another tenant is refused whoever writes it.
	got := e.try(t, ownerA, `INSERT INTO pqr.custom_profile (tenant_id, name, version, base, body, hash, state, created_by)
		VALUES ($1::uuid, 'custom/' || $2::text || '/x', '1.0.0', 'cnsa-aligned@0.9.0', '{}', repeat('b', 64), 'draft', $3)`, A, B, UA)
	c.ok(got != "1", "a profile named for B was saved in A: %s", got)
	// A new profile cannot arrive approved or previewed.
	got = e.try(t, ownerA, `INSERT INTO pqr.custom_profile (tenant_id, name, version, base, body, hash, state, created_by, approved_by, preview)
		VALUES ($1::uuid, 'custom/' || $1::text || '/y', '1.0.0', 'cnsa-aligned@0.9.0', '{}', repeat('b', 64), 'ready', $2, $3, '{}')`, A, UA, "a0000000-0000-4000-8000-0000000000a9")
	c.ok(got == "denied", "a profile was saved already approved: %s", got)
	// The author cannot approve; the database refuses activation without a second owner.
	got = e.try(t, ownerA, `UPDATE pqr.custom_profile SET state = 'active', approved_by = $2, activated_at = now(), preview = '{}' WHERE id = $1`,
		e.ids["cp_A2"], UA)
	c.ok(got != "1", "the author approved their own profile: %s", got)
	// An owner approves only as themselves.
	got = e.try(t, ownerA, `UPDATE pqr.custom_profile SET approved_by = 'a0000000-0000-4000-8000-0000000000a9' WHERE id = $1`, e.ids["cp_A2"])
	c.ok(got == "denied", "A's owner recorded another owner's approval: %s", got)
	c.ok(e.try(t, ownerA, `UPDATE pqr.custom_profile SET state = 'retired' WHERE id = $1`, e.ids["cp_B1"]) == "0", "A changed B's profile")
	c.ok(e.try(t, analystA, `UPDATE pqr.custom_profile SET problems = '[]' WHERE id = $1`, e.ids["cp_A2"]) == "0", "A's analyst changed a profile")
	// The worker writes previews for its tenant only.
	c.ok(is1(e.try(t, worker, `UPDATE pqr.custom_profile SET preview = '{}' WHERE id = $1`, e.ids["cp_A2"])), "worker-A could not store a preview")
	c.ok(e.try(t, worker, `UPDATE pqr.custom_profile SET preview = '{}' WHERE id = $1`, e.ids["cp_B1"]) == "0", "worker-A wrote B's preview")
	// An active version's body is fixed.
	got = e.try(t, ownerA, `UPDATE pqr.custom_profile SET body = '{"profile":"y"}' WHERE id = $1`, e.ids["cp_A1"])
	c.ok(got != "1", "an active profile's body changed: %s", got)
	// A tenant uses only its own active custom profiles.
	got = e.try(t, ownerB, `UPDATE pqr.tenant SET profile = 'custom/' || $2::text || '/strict' WHERE id = $1`, B, A)
	c.ok(got != "1", "B took A's profile: %s", got)
	got = e.try(t, ownerB, `UPDATE pqr.tenant SET profile = 'custom/' || $1::text || '/strict' WHERE id = $1::uuid`, B)
	c.ok(got != "1", "B used a profile that is only a draft: %s", got)
	c.ok(is1(e.try(t, ownerA, `UPDATE pqr.tenant SET profile = 'custom/' || $1::text || '/strict' WHERE id = $1::uuid`, A)), "A could not use its active profile")
	// The audit destination: an owner's, for its own tenant; the worker
	// records deliveries; nobody else.
	c.ok(e.try(t, ownerB, `INSERT INTO pqr.audit_destination (tenant_id, bucket, created_by) VALUES ($1, 'b-bucket', $2)`, B, UB) == "1",
		"B's owner could not set its destination")
	c.ok(e.try(t, ownerA, `INSERT INTO pqr.audit_destination (tenant_id, bucket, created_by) VALUES ($1, 'x-bucket', $2)`, B, UA) == "denied",
		"A's owner set B's destination")
	c.ok(e.try(t, analystA, `UPDATE pqr.audit_destination SET bucket = 'evil-bucket'`) == "0", "A's analyst changed the destination")
	c.ok(e.try(t, ownerB, `UPDATE pqr.audit_destination SET bucket = 'evil-bucket' WHERE tenant_id = $1`, A) == "0", "B changed A's destination")
	c.ok(e.try(t, worker, `UPDATE pqr.audit_destination SET last_seq = 9 WHERE tenant_id = $1`, A) == "1", "worker-A could not record a delivery")
	c.ok(e.try(t, ownerA, `UPDATE pqr.audit_destination SET prefix = 'elsewhere/' WHERE tenant_id = $1`, A) != "1", "a destination outside pqr-audit/")
}
