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
}
