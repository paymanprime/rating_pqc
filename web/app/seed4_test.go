package app

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/paymanprime/rating_pqc/verify/e4"
)

// Stage 4's rows in the seeded world, each with markers for who may see it.
func seedStage4(w *world, x func(string, ...any), id func(string) string, see func(string, ...string)) {
	TA, SA, SX := w.tenant[gA], w.sup[gSA], w.sup[gSX]
	// A challenge Alpha asked Xmail for, and one Xmail issued itself.
	x(`INSERT INTO pqr.challenge (value, supplier_id, tenant_id, endpoint, protocol, issued_by, expires_at) VALUES
		(decode(repeat('a1', 32), 'hex'), $1, $2, 'sftp.xmail.example', 'tls', 'user:a', now() + interval '1 hour'),
		(decode(repeat('c3', 32), 'hex'), $1, NULL, 'mx.xmail.example', 'tls', 'user:x', now() + interval '1 hour')`, SX, TA)
	see(strings.Repeat("a1", 32), gA, gSX)
	see("sftp.xmail.example", gA, gSX) // Alpha chose to ask Xmail to prove it
	see(strings.Repeat("c3", 32), gSX)
	for _, h := range []struct{ key, sup, ten, reason, host string }{
		{"heX", SX, "", "XMAIL-E4-REASON", "mx.xmail.example"}, {"heXA", SX, TA, "XMAIL-E4-ALPHA", "sftp.xmail.example"},
		{"heSA", SA, "", "ACMEPAY-E4-REASON", "api.acmepay.example"},
	} {
		x(`INSERT INTO pqr.handshake_evidence (id, supplier_id, tenant_id, protocol, endpoint, host, port, passed, reason, checker,
			record_key, record_sha256) VALUES ($1, $2, NULLIF($3, '')::uuid, 'tls', $5, $5, 443, false,
			$4, 'e4tls/1', 'evidence/x', 'h')`, id(h.key), h.sup, h.ten, h.reason, h.host)
	}
	see("XMAIL-E4-REASON", gA, gB, gSX, gSt)
	see("XMAIL-E4-ALPHA", gA, gSX, gSt)
	see("ACMEPAY-E4-REASON", gA, gSA, gSt)
	x(`INSERT INTO pqr.verification (id, supplier_id, artefact_id, answer_id, question_id, kind, verifier, input_sha256, passed, summary)
		VALUES ($1, $2, $3, $4, 'L1', 'cbom', 'cbom/1', 'h', false, 'XMAIL-VERIFIED-CBOM'),
		       ($5, $6, $7, $8, 'L1', 'cbom', 'cbom/1', 'h', false, 'ACMEPAY-VERIFIED-CBOM')`,
		id("vX"), SX, w.ids["fXa"], w.ids["aXL1"], id("vSA"), SA, w.ids["fSA"], w.ids["aSA"])
	see("XMAIL-VERIFIED-CBOM", gA, gB, gSX, gSt)
	see("ACMEPAY-VERIFIED-CBOM", gA, gSA, gSt)

	// Disputes: Xmail's about an observation, re-measured with a record;
	// Acmepay's about a grade, upheld and corrected. Buyers with the
	// supplier on their list see the dispute and its correction, not its log.
	rm := `{"endpoint": "mx.xmail.example:443/tls", "requested": "2026-12-01T10:00:00Z", "measurements": [{"region": "us-east-1",
		"at": "2026-12-01T10:05:00Z", "outcome": "ok", "summary": "XMAIL-REMEASURED-SUMMARY", "record": "` + strings.Repeat("ab", 32) + `",
		"body": "` + base64.StdEncoding.EncodeToString([]byte(`{"XMAIL-RECORD-BYTES": true}`)) + `"}]}`
	x(`INSERT INTO pqr.dispute (id, supplier_id, opened_by, subject, finding, endpoint, reason, state, clock_start, ack_due, decide_due,
		acked_at, acked_by, remeasure_due, remeasured_at, remeasure_result) VALUES ($1, $2, $3, 'observation', 'XMAIL-DISPUTE-FINDING',
		'mx.xmail.example:443/tls', 'XMAIL-DISPUTE-REASON', 'remeasured', now(), now() + interval '2 days', now() + interval '14 days',
		now(), 'signer@pqr.example', now() + interval '1 day', now(), $4)`, id("dX"), SX, w.ids["uSX"], rm)
	x(`INSERT INTO pqr.dispute_log (dispute_id, supplier_id, actor, state, note) VALUES ($1, $2, 'signer:signer@pqr.example', 'acknowledged', 'XMAIL-DISPUTE-LOG')`,
		w.ids["dX"], SX)
	see(w.ids["dX"], gSX, gA, gB, gSt)
	for _, m := range []string{"XMAIL-DISPUTE-FINDING", "XMAIL-DISPUTE-REASON", "XMAIL-REMEASURED-SUMMARY"} {
		see(m, gSX, gA, gB, gSt)
	}
	see("XMAIL-DISPUTE-LOG", gSX, gSt)
	see("mx.xmail.example", gA, gB, gSX, gSt) // as before, and the signer, who re-measures the disputed endpoint
	see("XMAIL-RECORD-BYTES", gSX)
	x(`INSERT INTO pqr.dispute (id, supplier_id, opened_by, subject, finding, reason, state, clock_start, ack_due, decide_due,
		acked_at, acked_by, decided_at, decided_by, outcome, decision, corrected_at) VALUES ($1, $2, $3, 'grade', 'ACMEPAY-DISPUTE-FINDING',
		'ACMEPAY-DISPUTE-REASON', 'corrected', now(), now() + interval '2 days', now() + interval '14 days', now(), 's', now(), 's', 'upheld',
		'ACMEPAY-DECISION', now())`, id("dSA"), SA, w.ids["uSA"])
	x(`INSERT INTO pqr.correction (dispute_id, supplier_id, finding, description) VALUES ($1, $2, 'ACMEPAY-DISPUTE-FINDING', 'ACMEPAY-CORRECTION')`,
		w.ids["dSA"], SA)
	see(w.ids["dSA"], gSA, gA, gSt)
	for _, m := range []string{"ACMEPAY-DISPUTE-FINDING", "ACMEPAY-DISPUTE-REASON", "ACMEPAY-DECISION", "ACMEPAY-CORRECTION"} {
		see(m, gSA, gA, gSt)
	}

	// Regulator packs: each buyer's own, ready or failed.
	TB := w.tenant[gB]
	x(`INSERT INTO pqr.export (id, tenant_id, as_of, requested_by, state, files, bytes, ready_at, error) VALUES
		($1, $2, '2026-11-30', $3, 'ready', 17, 4096, now(), NULL), ($4, $2, '2026-11-29', $3, 'failed', NULL, NULL, NULL, 'ALPHA-EXPORT-ERROR'),
		($5, $6, '2026-11-30', $7, 'ready', 17, 4096, now(), NULL)`, id("xA"), TA, w.ids["uAo"], id("xAf"), id("xB"), TB, w.ids["uBo"])
	see(w.ids["xA"], gA)
	see(w.ids["xAf"], gA)
	see("ALPHA-EXPORT-ERROR", gA)
	see(w.ids["xB"], gB)
	see("ALPHA-PACK-BYTES", gA)
	see("BETA-PACK-BYTES", gB)

	// API keys, webhooks and deliveries: each buyer's own.
	w.ids["kA"], w.ids["kB"] = "d1e2f3a4b5c6d7e8f9a0b1c2", "e1f2a3b4c5d6e7f8a9b0c1d2"
	x(`INSERT INTO pqr.api_key (id, tenant_id, name, scopes, secret_sha256, created_by) VALUES
		($1, $2, 'ALPHA-KEY-NAME', '{read}', decode(repeat('11', 32), 'hex'), $3), ($4, $5, 'BETA-KEY-NAME', '{write}', decode(repeat('22', 32), 'hex'), $6)`,
		w.ids["kA"], TA, w.ids["uAo"], w.ids["kB"], TB, w.ids["uBo"])
	see(w.ids["kA"], gA)
	see(w.ids["kB"], gB)
	see("ALPHA-KEY-NAME", gA)
	see("BETA-KEY-NAME", gB)
	x(`INSERT INTO pqr.webhook (id, tenant_id, url, events, secret, created_by) VALUES
		($1, $2, 'https://hooks.alpha-hook-pqr.com/in', '{rating.changed}', decode(repeat('33', 32), 'hex'), $3),
		($4, $5, 'https://hooks.beta-hook-pqr.com/in', '{dispute.updated}', decode(repeat('44', 32), 'hex'), $6)`,
		id("whA"), TA, w.ids["uAo"], id("whB"), TB, w.ids["uBo"])
	see(w.ids["whA"], gA)
	see(w.ids["whB"], gB)
	see("alpha-hook-pqr.com", gA)
	see("beta-hook-pqr.com", gB)
	x(`INSERT INTO pqr.webhook_delivery (id, webhook_id, tenant_id, event, body, attempts, last_error) VALUES
		('dlv_ALPHA-DELIVERY', $1, $2, 'rating.changed', '{}', 2, 'ALPHA-DELIVERY-ERROR'), ('dlv_BETA-DELIVERY', $3, $4, 'dispute.updated', '{}', 1, 'BETA-DELIVERY-ERROR')`,
		w.ids["whA"], TA, w.ids["whB"], TB)
	for _, m := range []string{"dlv_ALPHA-DELIVERY", "ALPHA-DELIVERY-ERROR"} {
		see(m, gA)
	}
	for _, m := range []string{"dlv_BETA-DELIVERY", "BETA-DELIVERY-ERROR"} {
		see(m, gB)
	}

	// V3: a drawn pair, with the queue's grade and another grader's, which
	// the signer's blind view never shows.
	x(`INSERT INTO pqr.v3_pair (id, run, queue_id, stratum, position) VALUES ($1, 'V3-RUN', $2, 'core5/document', 1)`, id("v3A"), w.ids["qSA"])
	x(`INSERT INTO pqr.v3_grade (pair_id, grader, rubric, grade, note) VALUES ($1, 'queue', 1, 2, 'V3-QUEUE-NOTE'),
		($1, 'signer:consultant@rating.example', 0.5, 1, 'V3-OTHER-NOTE')`, w.ids["v3A"])
	see(w.ids["v3A"], gSt)
	see("V3-RUN", gSt)
	see("V3-QUEUE-NOTE")
	see("V3-OTHER-NOTE")

	// Single sign-on: each buyer's connection and domains.
	x(`INSERT INTO pqr.sso_connection (id, tenant_id, organization_id, role_groups) VALUES
		('conn_ALPHA-SSO', $1, 'org_ALPHA-ORG', '{"PQR Owners": "owner"}'), ('conn_BETA-SSO', $2, 'org_BETA-ORG', '{}')`, TA, TB)
	x(`INSERT INTO pqr.tenant_domain (tenant_id, domain, token, added_by, verified_at) VALUES
		($1, 'alpha-sso-pqr.com', 'pqr-verify=ALPHA-DOMAIN-TOKEN', $2, now()), ($3, 'beta-sso-pqr.com', 'pqr-verify=BETA-DOMAIN-TOKEN', $4, NULL)`,
		TA, w.ids["uAo"], TB, w.ids["uBo"])
	for _, m := range []string{"conn_ALPHA-SSO", "org_ALPHA-ORG", "alpha-sso-pqr.com", "ALPHA-DOMAIN-TOKEN"} {
		see(m, gA)
	}
	for _, m := range []string{"conn_BETA-SSO", "org_BETA-ORG", "beta-sso-pqr.com", "BETA-DOMAIN-TOKEN"} {
		see(m, gB)
	}
}

// stage4Server gives the seeded server its Stage 4 parts.
func stage4Server(w *world, s *Server) {
	s.Evidence = &Evidence{Service: &e4.Service{DB: w.app, Store: func(context.Context, string, []byte) error { return nil },
		Rescore: func(context.Context, *sql.Tx, string) error { return nil }},
		Image: "registry.example/pqr-evidence@sha256:0000", Upload: baseURL + "/evidence/v1/records",
		On: func(context.Context) (bool, error) { return true, nil }}
	s.RequirePasskeys = true
	s.SSO = &SSO{ClientID: "client_test", Secret: "sk_test", API: "http://sso.invalid", LookupTXT: func(context.Context, string) ([]string, error) {
		return nil, errors.New("no DNS in the route suite")
	}}
	s.Exports = &Exports{Get: func(_ context.Context, key string) ([]byte, error) {
		for g, m := range map[string]string{gA: "ALPHA-PACK-BYTES", gB: "BETA-PACK-BYTES"} {
			if strings.Contains(key, "/"+w.tenant[g]+"/") {
				return []byte("PK " + m), nil
			}
		}
		return nil, errors.New("no such object")
	}, Keys: func(context.Context) ([]byte, error) {
		return []byte(`{"format": "pqr-export-keys/1", "keys": []}`), nil
	}}
}
