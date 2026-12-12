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
}
