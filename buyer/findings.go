package buyer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Finding is one of a rating's findings.
type Finding struct {
	Code   string     `json:"code"`
	Ref    string     `json:"ref"` // an endpoint (host:port/protocol) or a question
	Detail string     `json:"detail,omitempty"`
	Date   *time.Time `json:"date,omitempty"`
}

// Evidence is one piece of evidence on file for the supplier, as this
// buyer may see it.
type Evidence struct {
	Kind     string    `json:"kind"` // answer, verification, handshake
	Item     string    `json:"item"` // question or endpoint
	Source   string    `json:"source,omitempty"`
	Passed   *bool     `json:"passed,omitempty"`
	Grade    string    `json:"grade,omitempty"`
	Summary  string    `json:"summary,omitempty"`
	At       time.Time `json:"at"`
	Ref      string    `json:"ref"` // its identifier
	Hash     string    `json:"sha256,omitempty"`
	Endpoint string    `json:"endpoint,omitempty"`
}

// FindingsFile is a supplier's findings with the evidence behind them.
type FindingsFile struct {
	Supplier       string     `json:"supplier"`
	Rating         string     `json:"rating,omitempty"`
	Snapshot       string     `json:"snapshot,omitempty"`
	SnapshotSHA256 string     `json:"snapshot_sha256,omitempty"`
	Findings       []Finding  `json:"findings"`
	Evidence       []Evidence `json:"evidence"`
}

// Findings returns the latest rating's findings for a supplier on the
// buyer's list, and the evidence on file.
func Findings(ctx context.Context, tx *sql.Tx, tenant, supplier string) (*FindingsFile, error) {
	f := &FindingsFile{Supplier: supplier, Findings: []Finding{}, Evidence: []Evidence{}}
	var on bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pqr.tenant_supplier WHERE tenant_id = $1 AND supplier_id::text = $2)`,
		tenant, supplier).Scan(&on); err != nil {
		return nil, err
	}
	if !on {
		return nil, ErrNotFound
	}
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT r.id::text, r.snapshot, s.sha256, r.findings FROM pqr.rating r JOIN pqr.rating_snapshot s ON s.id = r.snapshot
		WHERE r.tenant_id = $1 AND r.supplier_id::text = $2 ORDER BY r.computed_at DESC, r.id DESC LIMIT 1`, tenant, supplier).
		Scan(&f.Rating, &f.Snapshot, &f.SnapshotSHA256, &raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &f.Findings); err != nil {
			return nil, err
		}
		for i := range f.Findings {
			if f.Findings[i].Date != nil && f.Findings[i].Date.IsZero() {
				f.Findings[i].Date = nil
			}
		}
	}
	rs, err := tx.QueryContext(ctx, `
		SELECT 'answer', a.question_id, '', NULL::boolean, '', '', a.submitted_at, a.id::text, '', '' FROM pqr.answer a
		 WHERE a.supplier_id::text = $1 AND a.status = 'submitted'
		UNION ALL
		SELECT 'verification', v.question_id, v.verifier, v.passed, coalesce('E' || v.grade, ''), v.summary, v.created_at, v.id::text, v.input_sha256,
		  coalesce(v.endpoint, '') FROM pqr.verification v WHERE v.supplier_id::text = $1
		UNION ALL
		SELECT 'handshake', h.endpoint, h.checker, h.passed, CASE WHEN h.passed THEN 'E4' ELSE '' END, h.reason, h.checked_at, h.id::text,
		  h.record_sha256, h.host || ':' || h.port || '/' || h.protocol FROM pqr.handshake_evidence h WHERE h.supplier_id::text = $1
		ORDER BY 7 DESC, 8 LIMIT 1000`, supplier)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	for rs.Next() {
		var e Evidence
		var passed sql.NullBool
		var at sql.NullTime
		if err := rs.Scan(&e.Kind, &e.Item, &e.Source, &passed, &e.Grade, &e.Summary, &at, &e.Ref, &e.Hash, &e.Endpoint); err != nil {
			return nil, err
		}
		if passed.Valid {
			e.Passed = &passed.Bool
		}
		e.At = at.Time
		f.Evidence = append(f.Evidence, e)
	}
	return f, rs.Err()
}
