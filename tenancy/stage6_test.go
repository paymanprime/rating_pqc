package tenancy_test

// Stage 6's tables in the tenancy suite: custom profiles (the Enterprise
// tier), and the tables the later Stage 6 work adds.

import (
	"testing"

	"github.com/paymanprime/rating_pqc/tenancy"
)

var tablesStage6 = []string{"custom_profile", "audit_destination", "dsync_directory", "dsync_group", "dsync_user", "dsync_member",
	"dsync_group_role", "dsync_event", "dsync_hold", "dsync_cursor",
	"platform", "platform_key", "platform_grant", "platform_usage", "platform_usage_batch", "offline_batch", "offline_challenge"}

// The application reads platforms' public columns only.
func init() { readColumns["platform"] = "id, name, description, disabled_at" }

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
	// Directory sync: A's and B's directories, A's mirror, mappings, an
	// applied event each, and a removal A holds.
	x(`INSERT INTO pqr.dsync_directory (tenant_id, directory_id, organization_id, linked_by) VALUES ($1, 'directory_A', 'org_A', $2), ($3, 'directory_B', 'org_B', $4)`, A, UA, B, UB)
	x(`INSERT INTO pqr.dsync_group (tenant_id, group_id, name, present, seen_at) VALUES ($1, 'g-a', 'A group', true, now()), ($2, 'g-b', 'B group', true, now())`, A, B)
	x(`INSERT INTO pqr.dsync_user (tenant_id, dir_user_id, email, state, active, role, user_id, seen_at) VALUES ($1, 'du-a', 'viewer@a.example', 'active', true, 'viewer', $2, now())`, A, UAvw)
	x(`INSERT INTO pqr.dsync_member (tenant_id, group_id, dir_user_id, member, seen_at) VALUES ($1, 'g-a', 'du-a', true, now())`, A)
	x(`INSERT INTO pqr.dsync_group_role (tenant_id, group_id, role, state, requested_by) VALUES ($1, 'g-a', 'viewer', 'active', $2), ($3, 'g-b', 'analyst', 'active', $4)`, A, UA, B, UB)
	x(`INSERT INTO pqr.dsync_event (event_id, tenant_id, type) VALUES ('event_a', $1, 'dsync.user.created'), ('event_b', $2, 'dsync.user.created')`, A, B)
	x(`INSERT INTO pqr.dsync_hold (tenant_id, dir_user_id, user_id, why) VALUES ($1, 'du-a', $2, 'test')`, A, UAvw)
	// The data API: two platforms (one disabled), a key, S1's grants to all
	// and to one document, S3's to the disabled one, usage and a batch.
	x(`INSERT INTO pqr.platform (id, name, created_by) VALUES ('9a000000-0000-4000-8000-000000000001', 'RatingCo', 't')`)
	x(`INSERT INTO pqr.platform (id, name, created_by, disabled_at) VALUES ('9a000000-0000-4000-8000-000000000002', 'GoneCo', 't', now())`)
	x(`INSERT INTO pqr.platform_key (id, platform_id, secret_sha256, created_by) VALUES ('0123456789abcdef01234567', '9a000000-0000-4000-8000-000000000001', decode(repeat('ab', 32), 'hex'), 't')`)
	x(`INSERT INTO pqr.platform_grant (supplier_id, platform_id, artefact_id, granted_by) VALUES ($1, '9a000000-0000-4000-8000-000000000001', NULL, $2),
		($1, '9a000000-0000-4000-8000-000000000001', $3, $2), ($4, '9a000000-0000-4000-8000-000000000002', NULL, $2)`, S1, US1, e.ids["f_s1_granted"], S3)
	x(`INSERT INTO pqr.platform_usage (platform_id, request_id, route, records) VALUES ('9a000000-0000-4000-8000-000000000001', 'r1', 'listEvidence', 3)`)
	x(`INSERT INTO pqr.platform_usage_batch (id, platform_id, requests, records) VALUES (gen_random_uuid(), '9a000000-0000-4000-8000-000000000001', 1, 3)`)
	// The on-premises verifier: A's batch for S1, B's for S1, S1's own; a
	// challenge each.
	for _, b := range []struct{ name, tenant, op string }{{"ob_A", A, "buyer"}, {"ob_B", B, "buyer"}, {"ob_S1", "", "supplier"}} {
		x(`INSERT INTO pqr.offline_batch (id, supplier_id, tenant_id, operator, issued_by, expires_at, deadline, attempts, endpoints, batch_json, batch_sha256, signed, state)
			VALUES ($1, $2, NULLIF($3, '')::uuid, $4, gen_random_uuid(), now() + interval '14 days', now() + interval '21 days', 1, 1, '{}', 'h', '{}', 'issued')`,
			id(b.name), S1, b.tenant, b.op)
		x(`INSERT INTO pqr.offline_challenge (value, batch_id, supplier_id, endpoint, port) VALUES (sha256(gen_random_uuid()::text::bytea), $1, $2, 'sftp.payroll.example', 443)`, e.ids[b.name], S1)
	}
}

func (e *env) allowedStage6(pr principal, table string, r row, onList func(string) bool) bool {
	p := pr.p
	buyer := p.Tenant != "" && p.Supplier == ""
	switch table {
	case "custom_profile":
		return buyer && r["tenant_id"] == p.Tenant
	case "audit_destination", "dsync_directory", "dsync_group", "dsync_user", "dsync_member", "dsync_group_role", "dsync_hold":
		return buyer && r["tenant_id"] == p.Tenant && (p.Role == tenancy.Owner || p.Role == tenancy.System)
	case "dsync_event":
		return buyer && r["tenant_id"] == p.Tenant && p.Role == tenancy.System
	case "dsync_cursor":
		return p.Role == tenancy.Service && p.Tenant == "" && p.Supplier == ""
	case "platform":
		// Suppliers see the platforms they may license to; the service all.
		_, disabled := r["disabled_at"]
		return (p.Role == tenancy.Supplier && !disabled) || (p.Role == tenancy.Service && p.Tenant == "")
	case "platform_grant":
		return p.Role == tenancy.Supplier && r["supplier_id"] == p.Supplier
	case "offline_batch":
		_, buyerRun := r["tenant_id"]
		return (p.Role == tenancy.Supplier && r["supplier_id"] == p.Supplier && !buyerRun) ||
			(buyer && p.Role != tenancy.System && r["tenant_id"] == p.Tenant) || (p.Role == tenancy.Service && p.Tenant == "")
	case "offline_challenge":
		return p.Role == tenancy.Service && p.Tenant == ""
	}
	return false
}

var wantStage6 = map[string]int{
	"A-owner/custom_profile": 2, "A-viewer/custom_profile": 2, "worker-A/custom_profile": 2, "B-owner/custom_profile": 1,
	"S1-contact/custom_profile": 0, "service/custom_profile": 0, "signer/custom_profile": -1,
	"A-owner/audit_destination": 1, "A-viewer/audit_destination": 0, "worker-A/audit_destination": 1, "B-owner/audit_destination": 0,
	"service/audit_destination": 0, "S1-contact/audit_destination": 0, "signer/audit_destination": -1,
	"A-owner/app_user": 4, "A-viewer/app_user": 4, // the second owner who approved A's profile
	"A-owner/dsync_directory": 1, "A-analyst/dsync_directory": 0, "worker-A/dsync_directory": 1, "B-owner/dsync_directory": 1,
	"service/dsync_directory": 0, "S1-contact/dsync_directory": 0, "signer/dsync_directory": -1,
	"A-owner/dsync_user": 1, "A-viewer/dsync_user": 0, "worker-A/dsync_user": 1, "B-owner/dsync_user": 0, "service/dsync_user": 0,
	"A-owner/dsync_group_role": 1, "A-analyst/dsync_group_role": 0, "worker-A/dsync_group_role": 1, "B-owner/dsync_group_role": 1,
	"A-owner/dsync_event": 0, "worker-A/dsync_event": 1, "service/dsync_event": 0,
	"A-owner/dsync_hold": 1, "A-viewer/dsync_hold": 0, "worker-A/dsync_hold": 1, "B-owner/dsync_hold": 0,
	"service/dsync_cursor": 1, "A-owner/dsync_cursor": 0, "worker-A/dsync_cursor": 0, "signer/dsync_cursor": -1,
	"S1-contact/platform": 1, "service/platform": 2, "A-owner/platform": 0, "worker-A/platform": 0, "signer/platform": -1,
	"S1-contact/platform_grant": 2, "S2-contact/platform_grant": 0, "A-owner/platform_grant": 0, "service/platform_grant": 0,
	"A-owner/platform_key": -1, "service/platform_key": -1, "S1-contact/platform_usage": -1, "service/platform_usage_batch": -1,
	"A-owner/offline_batch": 1, "A-viewer/offline_batch": 1, "worker-A/offline_batch": 0, "B-owner/offline_batch": 1, "S1-contact/offline_batch": 1,
	"S2-contact/offline_batch": 0, "service/offline_batch": 3, "S1-contact/offline_challenge": 0, "A-owner/offline_challenge": 0, "service/offline_challenge": 3,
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

	// Directory sync. Owners link their own tenant's directory, as themselves.
	c.ok(e.try(t, ownerA, `INSERT INTO pqr.dsync_directory (tenant_id, directory_id, organization_id, linked_by) VALUES ($1, 'directory_x', 'org_x', $2)`, B, UA) == "denied",
		"A's owner linked a directory for B")
	c.ok(e.try(t, analystA, `UPDATE pqr.dsync_directory SET state = 'off'`) == "0", "A's analyst unlinked the directory")
	c.ok(e.try(t, ownerB, `UPDATE pqr.dsync_directory SET paused_at = NULL WHERE tenant_id = $1`, A) == "0", "B resumed A's directory")
	// The mirror is the worker's, for its tenant only.
	mirror := `INSERT INTO pqr.dsync_user (tenant_id, dir_user_id, email, state, active, role, seen_at) VALUES ($1, 'du-x', 'x@a.example', 'active', true, 'owner', now())`
	c.ok(e.try(t, ownerA, mirror, A) == "denied", "A's owner wrote the directory mirror")
	c.ok(is1(e.try(t, worker, mirror, A)), "worker-A could not write A's mirror")
	c.ok(e.try(t, worker, mirror, B) == "denied", "worker-A wrote B's mirror")
	// Mappings: owners only, as themselves; never a staff role.
	mapping := `INSERT INTO pqr.dsync_group_role (tenant_id, group_id, role, state, requested_by) VALUES ($1, 'g-new', $2, $3, $4)`
	c.ok(is1(e.try(t, ownerA, mapping, A, "analyst", "active", UA)), "A's owner could not map a group")
	c.ok(e.try(t, analystA, mapping, A, "analyst", "active", UAan) == "denied", "A's analyst mapped a group")
	c.ok(e.try(t, worker, mapping, A, "analyst", "active", UA) == "denied", "worker-A mapped a group")
	c.ok(e.try(t, ownerA, mapping, A, "signer", "active", UA) != "1", "a group was mapped to a staff role")
	c.ok(e.try(t, ownerA, mapping, A, "owner", "active", UA) != "1", "an owner mapping was made active by its requester")
	// Only the worker grants or removes access from the directory, in its tenant.
	got = e.try(t, ownerA, `SELECT pqr.dsync_provision('new@a.example', 'N', 'owner')`)
	c.ok(got != "1", "A's owner provisioned through the directory function: %s", got)
	got = e.try(t, worker, `SELECT pqr.dsync_provision('new@b.example', 'N', 'owner')`)
	c.ok(got != "1", "worker-A provisioned an address outside A's verified domains: %s", got)
	c.ok(is1(e.try(t, worker, `SELECT pqr.dsync_provision('new@a.example', 'N', 'analyst')`)), "worker-A could not provision in A")
	got = e.try(t, ownerA, `SELECT pqr.dsync_remove($1)`, UAan)
	c.ok(got != "1", "A's owner called the directory's removal: %s", got)
	// The cursor is the service's.
	c.ok(e.try(t, ownerA, `UPDATE pqr.dsync_cursor SET after = 'x'`) == "0", "A's owner moved the events cursor")
	c.ok(is1(e.try(t, principals[7], `UPDATE pqr.dsync_cursor SET after = 'x'`)), "the service could not move the cursor")

	// The data API. A supplier licenses only itself, as itself, and only its
	// own documents; it revokes only its own grants, and a grant never
	// changes otherwise.
	s1, s2 := principals[4], principals[5]
	lic := `INSERT INTO pqr.platform_grant (supplier_id, platform_id, artefact_id, granted_by) VALUES ($1, '9a000000-0000-4000-8000-000000000001', $2, $3)`
	c.ok(e.try(t, s2, lic, S2, nil, US2) == "1", "S2 could not license a platform")
	c.ok(e.try(t, s2, lic, S1, nil, US2) == "denied", "S2 licensed S1's evidence")
	c.ok(e.try(t, s2, lic, S2, nil, US1) == "denied", "S2 licensed as someone else")
	c.ok(e.try(t, s2, lic, S2, e.ids["f_s1_private"], US2) == "denied", "S2 licensed S1's document")
	c.ok(e.try(t, ownerA, lic, S1, nil, UA) == "denied", "a buyer licensed a supplier's evidence")
	c.ok(e.try(t, s2, `UPDATE pqr.platform_grant SET revoked_at = now(), revoked_by = $1 WHERE supplier_id = $2`, US2, S1) == "0", "S2 revoked S1's grant")
	got = e.try(t, s1, `UPDATE pqr.platform_grant SET artefact_id = NULL WHERE artefact_id IS NOT NULL`)
	c.ok(got != "1", "S1 widened a grant: %s", got)
	c.ok(e.try(t, s1, `UPDATE pqr.platform_grant SET revoked_at = now(), revoked_by = $1 WHERE artefact_id IS NULL`, US1) == "1", "S1 could not revoke its grant")
	// Usage and keys are nobody's in the application; the platform role
	// meters only for its own platform, through the function.
	c.ok(e.try(t, principals[7], `UPDATE pqr.platform_usage SET records = 0`) == "denied", "the service changed usage directly")
	c.ok(e.try(t, ownerA, `SELECT pqr.platform_meter('x', 'y', 1)`) == "denied", "a tenant metered a platform's request")
	c.ok(e.try(t, ownerA, `SELECT * FROM pqr.platform_usage_cut('9a000000-0000-4000-8000-000000000001')`) != "1", "a tenant cut a usage batch")

	// On-premises batches are made through offline_issue only, by the
	// supplier or a buyer's analyst or owner; their challenges are the
	// service's.
	c.ok(e.try(t, ownerA, `INSERT INTO pqr.offline_batch (supplier_id, tenant_id, operator, issued_by, expires_at, deadline, attempts, endpoints, batch_json, batch_sha256)
		VALUES ($1, $2, 'buyer', $3, now() + interval '1 day', now() + interval '8 days', 1, 1, '{}', 'h')`, S1, A, UA) == "denied", "A's owner made a batch directly")
	c.ok(e.try(t, ownerA, `UPDATE pqr.offline_batch SET state = 'accepted'`) == "0", "A's owner accepted its own batch")
	c.ok(e.try(t, s1, `UPDATE pqr.offline_challenge SET used_at = NULL`) == "0", "S1 reset a challenge")
	issue := `SELECT pqr.offline_issue(gen_random_uuid(), $1, 1, 7, '{}', 'h', ARRAY['sftp.payroll.example'], ARRAY[22], ARRAY[sha256(gen_random_uuid()::text::bytea)], now())`
	got = e.try(t, principals[2], issue, S1)
	c.ok(got != "1", "A's viewer issued a batch: %s", got)
	got = e.try(t, ownerB, issue, S2)
	c.ok(got != "1", "B issued a batch for a supplier not on its list: %s", got)
	got = e.try(t, s2, issue, S1)
	c.ok(got != "1", "S2 issued a batch for S1: %s", got)
	got = e.try(t, principals[7], `SELECT * FROM pqr.offline_spend($1, '\x00')`, e.ids["ob_A"])
	c.ok(got == "0", "the service spent a challenge that is not the batch's: %s", got)
}
