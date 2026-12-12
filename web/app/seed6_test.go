package app

// Stage 6's rows in the seeded world, each with markers for who may see it.
func seedStage6(w *world, x func(string, ...any), id func(string) string, see func(string, ...string)) {
	TA, TB := w.tenant[gA], w.tenant[gB]
	// Custom profiles: Alpha's draft, Beta's draft. The body carries a marker.
	x(`INSERT INTO pqr.custom_profile (id, tenant_id, name, version, base, body, hash, state, created_by, problems)
		VALUES ($1, $3::uuid, 'custom/' || $3::text || '/alpha-strict', '1.0.0', 'cnsa-aligned@0.9.0', '{"profile":"ALPHA-PROFILE-BODY"}', repeat('a', 64), 'draft', $5,
		        '[{"error":true,"rule":"coverage","text":"ALPHA-PROFILE-PROBLEM"}]'),
		       ($2, $4::uuid, 'custom/' || $4::text || '/beta-strict', '1.0.0', 'cnsa-aligned@0.9.0', '{"profile":"BETA-PROFILE-BODY"}', repeat('b', 64), 'draft', $6, '[]')`,
		id("cpA"), id("cpB"), TA, TB, w.ids["uAo"], w.ids["uBo"])
	for _, m := range []string{w.ids["cpA"], "alpha-strict", "ALPHA-PROFILE-BODY", "ALPHA-PROFILE-PROBLEM"} {
		see(m, gA)
	}
	for _, m := range []string{w.ids["cpB"], "beta-strict", "BETA-PROFILE-BODY"} {
		see(m, gB)
	}
	// Beta's audit destination, and a record in each tenant's chain.
	x(`INSERT INTO pqr.audit_destination (tenant_id, bucket, created_by) VALUES ($1, 'beta-siem-bucket', $2)`, TB, w.ids["uBo"])
	see("beta-siem-bucket", gB)
	x(`INSERT INTO audit.log (tenant_id, actor, action, object, detail) VALUES ($1, 'user:seed', 'settings.update', 'ALPHA-AUDIT-OBJECT', ''),
		($2, 'user:seed', 'settings.update', 'BETA-AUDIT-OBJECT', '')`, TA, TB)
	see("ALPHA-AUDIT-OBJECT", gA)
	see("BETA-AUDIT-OBJECT", gB)
	// Beta's linked directory: a group mapped to viewer, a person it
	// provisioned (Beta's viewer), and a removal held while it is paused.
	x(`INSERT INTO pqr.dsync_directory (tenant_id, directory_id, organization_id, name, linked_by, paused_at)
		VALUES ($1, 'directory_BETA-DIR', 'org_BETA-ORG', 'BETA-DIRECTORY-NAME', $2, now())`, TB, w.ids["uBo"])
	x(`INSERT INTO pqr.dsync_group (tenant_id, group_id, name, present, seen_at) VALUES ($1, 'grp_BETA-DIR', 'BETA-DIR-GROUP', true, now())`, TB)
	x(`INSERT INTO pqr.dsync_user (tenant_id, dir_user_id, email, name, state, active, role, user_id, seen_at)
		VALUES ($1, 'du_BETA', 'viewer@beta.example', 'BETA-DIR-PERSON', 'active', false, '', $2, now())`, TB, w.ids["uBv"])
	x(`INSERT INTO pqr.dsync_member (tenant_id, group_id, dir_user_id, member, seen_at) VALUES ($1, 'grp_BETA-DIR', 'du_BETA', true, now())`, TB)
	x(`INSERT INTO pqr.dsync_group_role (tenant_id, group_id, role, state, requested_by) VALUES ($1, 'grp_BETA-DIR', 'viewer', 'active', $2)`, TB, w.ids["uBo"])
	x(`INSERT INTO pqr.dsync_hold (tenant_id, dir_user_id, user_id, why) VALUES ($1, 'du_BETA', $2, 'BETA-HELD-REASON')`, TB, w.ids["uBv"])
	x(`INSERT INTO pqr.dsync_event (event_id, tenant_id, type) VALUES ('event_BETA-EVENT', $1, 'dsync.user.created')`, TB)
	for _, m := range []string{"directory_BETA-DIR", "BETA-DIRECTORY-NAME", "grp_BETA-DIR", "BETA-DIR-GROUP", "BETA-DIR-PERSON", "BETA-HELD-REASON", "event_BETA-EVENT"} {
		see(m, gB)
	}
}
