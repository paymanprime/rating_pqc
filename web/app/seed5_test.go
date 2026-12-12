package app

// Stage 5's rows in the seeded world, each with markers for who may see it.
func seedStage5(w *world, x func(string, ...any), id func(string) string, see func(string, ...string)) {
	TA, TB, SX, SA := w.tenant[gA], w.tenant[gB], w.sup[gSX], w.sup[gSA]
	// Identity providers: one discovery found for Xmail (both buyers and
	// Xmail see it), one each buyer declared for Xmail, one for Acmepay.
	x(`INSERT INTO pqr.idp (id, supplier_id, tenant_id, kind, url, entity, source) VALUES
		($1, $5, NULL, 'oidc', 'https://xmail-found-idp.example', '', 'discovered'),
		($2, $5, $6, 'saml', 'https://idp.xmail.example/alpha-declared-saml', 'ALPHA-SAML-ENTITY', 'buyer'),
		($3, $5, $7, 'oidc', 'https://sso.xmail.example/beta-declared-oidc', '', 'buyer'),
		($4, $8, $6, 'oidc', 'https://login.acmepay.example/alpha-acmepay-idp', '', 'buyer')`,
		id("iX"), id("iXA"), id("iXB"), id("iSA"), SX, TA, TB, SA)
	see(w.ids["iX"], gA, gB, gSX)
	see("xmail-found-idp.example", gA, gB, gSX)
	see(w.ids["iXA"], gA)
	see("alpha-declared-saml", gA)
	see("ALPHA-SAML-ENTITY", gA)
	see(w.ids["iXB"], gB)
	see("beta-declared-oidc", gB)
	see(w.ids["iSA"], gA)
	see("alpha-acmepay-idp", gA)
	// Previews of Alpha's and Beta's ratings of Xmail under method 1.1.
	x(`INSERT INTO pqr.rating_preview (tenant_id, supplier_id, method, score, lo, hi, band, bits, profile, profile_hash, snapshot, in_force_from)
		SELECT tenant_id, supplier_id, '1.1.0', CASE WHEN tenant_id = $1 THEN 61.23 ELSE 64.56 END, 55, 66, 'C', 'b', profile, profile_hash, snapshot,
		       now() + interval '20 days' FROM pqr.rating WHERE supplier_id = $2`, TA, SX)
	see("61.2", gA) // shown to one decimal
	see("64.6", gB)
	// Alpha's risk-platform connector, with one vendor to match and one
	// parked; Beta's, with one to match. The secret is opaque bytes (a
	// sealed secret is never shown).
	x(`INSERT INTO pqr.connector (id, tenant_id, platform, base_url, client_id, secret, created_by, last_error)
		VALUES ($1, $3, 'servicenow', 'https://alpha-grc-instance.service-now.com', 'alpha-oauth-client', decode(repeat('ab', 40), 'hex'), $5, ''),
		       ($2, $4, 'servicenow', 'https://beta-grc-instance.service-now.com', 'beta-oauth-client', decode(repeat('cd', 40), 'hex'), $6, '')`,
		id("cnA"), id("cnB"), TA, TB, w.ids["uAo"], w.ids["uBo"])
	x(`INSERT INTO pqr.connector_vendor (connector_id, tenant_id, vendor_id, name, website, state, supplier_id, matched_by, error) VALUES
		($1, $3, 'v0001', 'Alpha-Vendor-Review', 'https://alpha-vendor.example', 'review', NULL, '', ''),
		($1, $3, 'v0002', 'Alpha-Vendor-Parked', 'https://acmepay.example', 'parked', $5, 'domain', 'ALPHA-PARKED-ERROR'),
		($2, $4, 'v0001', 'Beta-Vendor-Review', 'https://beta-vendor.example', 'review', NULL, '', '')`,
		w.ids["cnA"], w.ids["cnB"], TA, TB, SA)
	for _, m := range []string{w.ids["cnA"], "alpha-grc-instance", "alpha-oauth-client", "Alpha-Vendor-Review", "Alpha-Vendor-Parked", "ALPHA-PARKED-ERROR"} {
		see(m, gA)
	}
	for _, m := range []string{w.ids["cnB"], "beta-grc-instance", "beta-oauth-client", "Beta-Vendor-Review"} {
		see(m, gB)
	}
}
