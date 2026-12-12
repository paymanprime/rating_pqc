package app

import (
	"context"
	"database/sql"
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
}

// stage4Server gives the seeded server its Stage 4 parts.
func stage4Server(w *world, s *Server) {
	s.Evidence = &Evidence{Service: &e4.Service{DB: w.app, Store: func(context.Context, string, []byte) error { return nil },
		Rescore: func(context.Context, *sql.Tx, string) error { return nil }},
		Image: "registry.example/pqr-evidence@sha256:0000", Upload: baseURL + "/evidence/v1/records",
		On: func(context.Context) (bool, error) { return true, nil }}
}
