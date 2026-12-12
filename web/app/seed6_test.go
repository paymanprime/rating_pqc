package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"

	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/offline"
)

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
	// The data API: a platform every supplier may license, and Acmepay's
	// licence to it for one document.
	x(`INSERT INTO pqr.platform (id, name, description, created_by) VALUES ($1, 'DATA-PLATFORM-NAME', 'DATA-PLATFORM-ABOUT', 'test')`, id("plat"))
	x(`INSERT INTO pqr.platform_grant (id, supplier_id, platform_id, artefact_id, granted_by) VALUES ($1, $2, $3, $4, $5)`,
		id("plgSA"), w.sup[gSA], w.ids["plat"], w.ids["fSA"], w.ids["uSA"])
	for _, m := range []string{"DATA-PLATFORM-NAME", "DATA-PLATFORM-ABOUT", w.ids["plat"]} {
		see(m, gSA, gSB, gSX)
	}
	see(w.ids["plgSA"], gSA)
	// The on-premises verifier: Alpha's batch for Acmepay (signed), and
	// Acmepay's own batch.
	x(`INSERT INTO pqr.offline_batch (id, supplier_id, tenant_id, operator, issued_by, issued_at, expires_at, deadline, attempts, endpoints,
		batch_json, batch_sha256, signed, state)
		VALUES ($1, $3, $4, 'buyer', $5, now(), now() + interval '14 days', now() + interval '21 days', 2, 1, '{"m":"ALPHA-BATCH-JSON"}', 'h', '{"m":"ALPHA-BATCH-SIG"}', 'issued'),
		       ($2, $3, NULL, 'supplier', $6, now(), now() + interval '7 days', now() + interval '14 days', 1, 1, '{"m":"ACMEPAY-BATCH-JSON"}', 'h', '{"m":"ACMEPAY-BATCH-SIG"}', 'issued')`,
		id("obA"), id("obSA"), w.sup[gSA], TA, w.ids["uAo"], w.ids["uSA"])
	for _, m := range []string{w.ids["obA"], "ALPHA-BATCH-JSON", "ALPHA-BATCH-SIG"} {
		see(m, gA)
	}
	for _, m := range []string{w.ids["obSA"], "ACMEPAY-BATCH-JSON", "ACMEPAY-BATCH-SIG"} {
		see(m, gSA)
	}
}

// stage6Server switches on the on-premises verifier, with a test key.
func stage6Server(w *world, s *Server) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s.OnPrem = &offline.Service{DB: w.app, Alg: "Ed25519", Signers: []manifest.ContextSigner{edManifest{priv}},
		Verifier: func(alg, _ string, msg, sig []byte) bool { return alg == "Ed25519" && ed25519.Verify(pub, msg, sig) }}
	s.OnPremImage = "public.ecr.aws/pqr/onprem@sha256:test"
}

type edManifest struct{ k ed25519.PrivateKey }

func (e edManifest) SignManifest(_ context.Context, msg []byte) (manifest.Signature, error) {
	return manifest.Signature{Alg: "Ed25519", KeyID: "test", Sig: ed25519.Sign(e.k, msg)}, nil
}
