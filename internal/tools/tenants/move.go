package tenants

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/residency"
)

// Moving a tenant to the other region's stack (Stage 5 plan, "Migration"):
//
//  1. copy: the tenant's rows, and the supplier data released to it, are
//     read from this stack and written to the other in one transaction each
//     side, then counted and checksummed table by table on both sides, as
//     the restore drill does; a tenant-owned table that differs rolls the
//     copy back. The tenant's flags here are turned off in the same source
//     transaction, so this stack's workers stop acting for it.
//  2. switch: the directory entry names the new region; it replicates, and
//     from then on this stack redirects the tenant's requests and the other
//     serves them. Webhooks, the connector and sessions here end.
//  3. purge, seven days later: the rows are deleted here; the audit chain's
//     entries for the tenant are redacted, not deleted, so the chain still
//     verifies. Backups holding the rows expire on their 14-day schedule.

// step is one table's rows to copy.
type step struct {
	table  string
	filter string // over alias x, with $1 the tenant
	shared bool   // rows another tenant at the destination may already hold: kept there
	order  string // json_agg order, for tables whose insert order matters
}

const sups = `(SELECT ts.supplier_id FROM pqr.tenant_supplier ts WHERE ts.tenant_id = $1)`

// released answers: the supplier released its answers to the tenant.
const released = `(SELECT a.id FROM pqr.answer a WHERE a.supplier_id IN ` + sups + ` AND a.status = 'submitted'
	AND EXISTS (SELECT 1 FROM pqr.release_grant g WHERE g.supplier_id = a.supplier_id AND g.tenant_id = $1 AND g.artefact_id IS NULL AND g.revoked_at IS NULL))`

const artefacts = `(SELECT f.id FROM pqr.artefact f WHERE f.supplier_id IN ` + sups + ` AND (
	EXISTS (SELECT 1 FROM pqr.release_grant g WHERE g.artefact_id = f.id AND g.tenant_id = $1 AND g.revoked_at IS NULL)
	OR f.id IN (SELECT a.artefact_id FROM pqr.answer a WHERE a.id IN ` + released + `)
	OR f.id IN (SELECT q.artefact_id FROM pqr.grade_queue q WHERE q.answer_id IN ` + released + `)))`

// disputes about the tenant's suppliers whose document, if any, is copied.
const disputes = `(SELECT d.id FROM pqr.dispute d WHERE d.supplier_id IN ` + sups + ` AND (d.artefact_id IS NULL OR d.artefact_id IN ` + artefacts + `))`

var moveSteps = []step{
	{table: "tenant", filter: `x.id = $1`},
	{table: "tenant_flag", filter: `x.tenant_id = $1`},
	// Stage 6: the tenant's custom profiles, every version, so its ratings
	// recompute in the new region.
	{table: "custom_profile", filter: `x.tenant_id = $1`},
	{table: "supplier", filter: `x.id IN ` + sups, shared: true},
	{table: "app_user", filter: `x.tenant_id = $1`},
	{table: "app_user", filter: `x.supplier_id IN ` + sups, shared: true},
	{table: "tenant_supplier", filter: `x.tenant_id = $1`},
	{table: "endpoint", filter: `x.tenant_id = $1`},
	{table: "endpoint", filter: `x.tenant_id IS NULL AND x.supplier_id IN ` + sups, shared: true},
	{table: "data_flow", filter: `x.tenant_id = $1`},
	{table: "endpoint_exclusion", filter: `x.tenant_id = $1`},
	{table: "endpoint_role", filter: `x.tenant_id = $1`},
	{table: "idp", filter: `x.tenant_id = $1`},
	{table: "idp", filter: `x.tenant_id IS NULL AND x.supplier_id IN ` + sups, shared: true},
	{table: "artefact", filter: `x.id IN ` + artefacts, shared: true},
	{table: "answer", filter: `x.id IN ` + released, shared: true},
	{table: "grade_queue", filter: `x.answer_id IN ` + released, shared: true},
	{table: "contradiction", filter: `x.answer_id IN ` + released, shared: true},
	{table: "verification", filter: `x.answer_id IN ` + released + ` OR x.artefact_id IN ` + artefacts, shared: true},
	{table: "release_grant", filter: `x.tenant_id = $1`},
	{table: "campaign", filter: `x.tenant_id = $1`},
	{table: "campaign_item", filter: `x.tenant_id = $1`},
	{table: "challenge", filter: `x.tenant_id = $1`},
	// Stage 6: the on-premises verifier's batches, before the evidence
	// that names them: the tenant's own, and its suppliers' own runs.
	{table: "offline_batch", filter: `x.tenant_id = $1`},
	{table: "offline_batch", filter: `x.tenant_id IS NULL AND x.supplier_id IN ` + sups, shared: true},
	{table: "offline_challenge", filter: `x.batch_id IN (SELECT b.id FROM pqr.offline_batch b WHERE b.tenant_id = $1 OR (b.tenant_id IS NULL AND b.supplier_id IN ` + sups + `))`, shared: true},
	{table: "handshake_evidence", filter: `x.tenant_id = $1`},
	{table: "handshake_evidence", filter: `x.tenant_id IS NULL AND x.supplier_id IN ` + sups, shared: true},
	{table: "dispute", filter: `x.id IN ` + disputes, shared: true},
	{table: "correction", filter: `x.dispute_id IN ` + disputes, shared: true},
	{table: "rating_snapshot", filter: `x.tenant_id = $1`},
	{table: "rating", filter: `x.tenant_id = $1`},
	{table: "rating_preview", filter: `x.tenant_id = $1`},
	{table: "api_key", filter: `x.tenant_id = $1`},
	{table: "webhook", filter: `x.tenant_id = $1`},
	// Stage 5: the connector and its vendor decisions. Its client secret is
	// sealed with this stack's key and does not open in the other: the
	// owner enters it again there (the settings page says so).
	{table: "connector", filter: `x.tenant_id = $1`},
	{table: "connector_vendor", filter: `x.tenant_id = $1`},
	{table: "sso_connection", filter: `x.tenant_id = $1`},
	{table: "tenant_domain", filter: `x.tenant_id = $1`},
	{table: "export", filter: `x.tenant_id = $1`},
	{table: "passkey", filter: `x.email IN (SELECT u.email FROM pqr.app_user u WHERE u.tenant_id = $1)`, shared: true},
	// Stage 6: where the tenant's audit chain is delivered. The chain itself
	// moves verbatim (copyAudit); Stage 3's closed log takes no more rows.
	{table: "audit_destination", filter: `x.tenant_id = $1`},
	// Stage 6: the linked directory and its mirror. The destination applies
	// its events from the switch (dsync_routes follows the tenant's region);
	// its nightly comparison repairs anything that changed in between.
	{table: "dsync_directory", filter: `x.tenant_id = $1`},
	{table: "dsync_group", filter: `x.tenant_id = $1`},
	{table: "dsync_user", filter: `x.tenant_id = $1`},
	{table: "dsync_member", filter: `x.tenant_id = $1`},
	{table: "dsync_group_role", filter: `x.tenant_id = $1`},
	{table: "dsync_event", filter: `x.tenant_id = $1`},
	{table: "dsync_hold", filter: `x.tenant_id = $1`},
}

// derived are columns the destination makes itself, so they are neither
// copied nor compared: identities and the audit chain's links.
var derived = map[string]bool{"seq": true, "prev": true, "hash": true, "redacted_at": true}

// StepReport is one table's outcome.
type StepReport struct {
	Table    string `json:"table"`
	Shared   bool   `json:"shared,omitempty"`
	Rows     int    `json:"rows"`
	Source   string `json:"source_md5"`
	Dest     string `json:"dest_md5"`
	Inserted int    `json:"inserted"`
	Match    bool   `json:"match"`
}

// MoveReport is a copy's outcome.
type MoveReport struct {
	Tenant  string       `json:"tenant"`
	From    string       `json:"from"`
	To      string       `json:"to"`
	At      time.Time    `json:"at"`
	Steps   []StepReport `json:"steps"`
	Objects []string     `json:"objects"` // object prefixes to copy between the regions' buckets
	Kept    int          `json:"kept"`    // shared rows the destination already held, kept as they were
	Audit   AuditReport  `json:"audit"`   // the tenant's audit chain (Stage 6)
}

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// columns are a table's comparable columns, in order.
func columns(ctx context.Context, q querier, table string) ([]string, error) {
	rs, err := q.QueryContext(ctx, `SELECT a.attname FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'pqr' AND c.relname = $1 AND a.attnum > 0 AND NOT a.attisdropped AND a.attidentity = '' AND a.attgenerated = ''
		ORDER BY a.attnum`, table)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []string
	for rs.Next() {
		var c string
		if err := rs.Scan(&c); err != nil {
			return nil, err
		}
		if !derived[c] {
			out = append(out, `"`+c+`"`)
		}
	}
	return out, rs.Err()
}

func sum(ctx context.Context, q querier, s step, cols []string, tenant string) (int, string, error) {
	var n int
	var md5 string
	err := q.QueryRowContext(ctx, fmt.Sprintf(`SELECT count(*), md5(coalesce(string_agg(r::text, '|' ORDER BY r::text), ''))
		FROM (SELECT %s FROM pqr.%s x WHERE %s) r`, strings.Join(cols, ", "), s.table, s.filter), tenant).Scan(&n, &md5)
	return n, md5, err
}

func ownerTx(ctx context.Context, db *sql.DB, iso sql.IsolationLevel) (*sql.Tx, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: iso})
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE pqr_owner`); err != nil {
		tx.Rollback() //nolint:errcheck
		return nil, err
	}
	return tx, nil
}

// Copy copies a tenant from src (this stack) to dst (the other) and checks
// both sides; see the package comment. It refuses a tenant the destination
// already holds, so a copy is never applied twice.
func Copy(ctx context.Context, src, dst *sql.DB, tenant, by string, now time.Time) (*MoveReport, error) {
	from, err := residency.Stack(ctx, src)
	if err != nil {
		return nil, err
	}
	to, err := residency.Stack(ctx, dst)
	if err != nil {
		return nil, err
	}
	if from == to {
		return nil, fmt.Errorf("move: both databases are the %s stack", from)
	}
	if r, err := residency.RegionOf(ctx, src, tenant); err != nil {
		return nil, err
	} else if r != from {
		return nil, fmt.Errorf("move: the directory says tenant %s lives in %q, not here (%s)", tenant, r, from)
	}
	stx, err := ownerTx(ctx, src, sql.LevelRepeatableRead)
	if err != nil {
		return nil, err
	}
	defer stx.Rollback() //nolint:errcheck
	dtx, err := ownerTx(ctx, dst, sql.LevelReadCommitted)
	if err != nil {
		return nil, err
	}
	defer dtx.Rollback() //nolint:errcheck
	var held int
	if err := dtx.QueryRowContext(ctx, `SELECT count(*) FROM pqr.tenant WHERE id = $1`, tenant).Scan(&held); err != nil {
		return nil, err
	}
	if held > 0 {
		return nil, fmt.Errorf("move: the %s stack already holds tenant %s", to, tenant)
	}
	rep := &MoveReport{Tenant: tenant, From: from, To: to, At: now}
	colsOf := make([][]string, len(moveSteps))
	for i, s := range moveSteps {
		cols, err := columns(ctx, stx, s.table)
		if err != nil {
			return nil, err
		}
		colsOf[i] = cols
		n, md5, err := sum(ctx, stx, s, cols, tenant)
		if err != nil {
			return nil, fmt.Errorf("move: %s: %w", s.table, err)
		}
		order := "x::text"
		if s.order != "" {
			order = s.order
		}
		var rows []byte
		if err := stx.QueryRowContext(ctx, fmt.Sprintf(`SELECT coalesce(json_agg(x ORDER BY %s), '[]') FROM pqr.%s x WHERE %s`, order, s.table, s.filter),
			tenant).Scan(&rows); err != nil {
			return nil, fmt.Errorf("move: %s: %w", s.table, err)
		}
		res, err := dtx.ExecContext(ctx, fmt.Sprintf(`INSERT INTO pqr.%s (%s) SELECT %s FROM json_populate_recordset(NULL::pqr.%s, $1) ON CONFLICT DO NOTHING`,
			s.table, strings.Join(cols, ", "), strings.Join(cols, ", "), s.table), rows)
		if err != nil {
			return nil, fmt.Errorf("move: insert %s: %w", s.table, err)
		}
		ins, _ := res.RowsAffected()
		rep.Steps = append(rep.Steps, StepReport{Table: s.table, Shared: s.shared, Rows: n, Source: md5, Inserted: int(ins)})
	}
	// Checked once everything is in, since a filter may read rows a later
	// step inserted (a supplier's contacts by the buyer's list).
	for i, s := range moveSteps {
		r := &rep.Steps[i]
		dn, dmd5, err := sum(ctx, dtx, s, colsOf[i], tenant)
		if err != nil {
			return nil, fmt.Errorf("move: check %s: %w", s.table, err)
		}
		r.Dest, r.Match = dmd5, dn == r.Rows && dmd5 == r.Source
		if !r.Match {
			if !s.shared {
				return nil, fmt.Errorf("move: %s differs after the copy: %d rows (%s) here, %d (%s) there", s.table, r.Rows, r.Source, dn, dmd5)
			}
			rep.Kept += r.Rows - r.Inserted
		}
	}
	// Stage 6: the tenant's audit chain continues verbatim in the new stack:
	// each record must extend the head there with its own hash, so the
	// chain (and every checkpoint the customer holds) verifies across the
	// move. Its Stage 3 entries go with it, as they were.
	if rep.Audit, err = copyAudit(ctx, stx, dtx, tenant, from); err != nil {
		return nil, err
	}
	// Objects in the buckets: the tenant's packs, and the artefacts copied.
	rep.Objects = append(rep.Objects, "exports/"+tenant+"/")
	rs, err := stx.QueryContext(ctx, `SELECT x.id::text FROM pqr.artefact x WHERE x.id IN `+artefacts+` ORDER BY 1`, tenant)
	if err != nil {
		return nil, err
	}
	for rs.Next() {
		var id string
		if err := rs.Scan(&id); err != nil {
			rs.Close()
			return nil, err
		}
		rep.Objects = append(rep.Objects, "artefacts/"+id+"/")
	}
	rs.Close()
	if err := dtx.Commit(); err != nil {
		return nil, err
	}
	// The copy stands; this stack's workers stop acting for the tenant.
	body, _ := json.Marshal(rep)
	if _, err := stx.ExecContext(ctx, `UPDATE pqr.tenant_flag SET enabled = false, changed_by = $2, changed_at = now() WHERE tenant_id = $1`, tenant, "move:"+by); err != nil {
		return nil, err
	}
	if _, err := stx.ExecContext(ctx, `INSERT INTO pqr.tenant_move (tenant_id, to_region, copied_at, report, by) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id) DO UPDATE SET to_region = EXCLUDED.to_region, copied_at = EXCLUDED.copied_at, report = EXCLUDED.report, by = EXCLUDED.by`,
		tenant, to, now, body, by); err != nil {
		return nil, err
	}
	return rep, stx.Commit()
}

// AuditReport is what moved of the tenant's audit log.
type AuditReport struct {
	Records     int    `json:"records"`
	Head        string `json:"head"`
	Checkpoints int    `json:"checkpoints"`
	Legacy      int    `json:"legacy"`
}

func copyAudit(ctx context.Context, stx, dtx *sql.Tx, tenant, from string) (AuditReport, error) {
	var r AuditReport
	if _, err := dtx.ExecContext(ctx, `SET LOCAL pqr.audit_import = 'on'`); err != nil {
		return r, err
	}
	var rows []byte
	if err := stx.QueryRowContext(ctx, `SELECT coalesce(json_agg(x ORDER BY x.seq), '[]') FROM audit.log x WHERE x.tenant_id = $1`, tenant).Scan(&rows); err != nil {
		return r, err
	}
	res, err := dtx.ExecContext(ctx, `INSERT INTO audit.log (tenant_id, seq, at, supplier_id, actor, action, object, detail, prev, hash)
		SELECT tenant_id, seq, at, supplier_id, actor, action, object, detail, prev, hash
		FROM json_populate_recordset(NULL::audit.log, $1) ORDER BY seq`, rows)
	if err != nil {
		return r, fmt.Errorf("move: audit chain: %w", err)
	}
	n, _ := res.RowsAffected()
	r.Records = int(n)
	if _, err := dtx.ExecContext(ctx, `SET LOCAL pqr.audit_import = 'off'`); err != nil {
		return r, err
	}
	var srcHead, dstHead []byte
	_ = stx.QueryRowContext(ctx, `SELECT hash FROM audit.head WHERE tenant_id = $1`, tenant).Scan(&srcHead)
	_ = dtx.QueryRowContext(ctx, `SELECT hash FROM audit.head WHERE tenant_id = $1`, tenant).Scan(&dstHead)
	if !bytes.Equal(srcHead, dstHead) {
		return r, fmt.Errorf("move: the audit chain's head differs after the copy")
	}
	r.Head = hex.EncodeToString(dstHead)
	if err := stx.QueryRowContext(ctx, `SELECT coalesce(json_agg(x), '[]') FROM audit.checkpoint x WHERE x.tenant_id = $1`, tenant).Scan(&rows); err != nil {
		return r, err
	}
	if res, err = dtx.ExecContext(ctx, `INSERT INTO audit.checkpoint SELECT * FROM json_populate_recordset(NULL::audit.checkpoint, $1) ON CONFLICT DO NOTHING`, rows); err != nil {
		return r, err
	}
	n, _ = res.RowsAffected()
	r.Checkpoints = int(n)
	if err := stx.QueryRowContext(ctx, `SELECT coalesce(json_agg(x ORDER BY x.seq), '[]') FROM pqr.audit_log x WHERE x.tenant_id = $1 AND x.redacted_at IS NULL`,
		tenant).Scan(&rows); err != nil {
		return r, err
	}
	if res, err = dtx.ExecContext(ctx, `INSERT INTO audit.legacy_moved (tenant_id, seq, at, supplier_id, actor, action, object, detail, prev, hash, from_stack)
		SELECT tenant_id, seq, at, supplier_id, actor, action, object, detail, prev, hash, $2 FROM json_populate_recordset(NULL::pqr.audit_log, $1)
		ON CONFLICT DO NOTHING`, rows, from); err != nil {
		return r, err
	}
	n, _ = res.RowsAffected()
	r.Legacy = int(n)
	return r, nil
}

// Switch names the new region in the directory, which replicates; this
// stack's webhooks and sessions for the tenant end.
func Switch(ctx context.Context, db *sql.DB, tenant string, now time.Time) error {
	tx, err := ownerTx(ctx, db, sql.LevelReadCommitted)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var to string
	var copied sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT to_region, copied_at FROM pqr.tenant_move WHERE tenant_id = $1 FOR UPDATE`, tenant).Scan(&to, &copied)
	if errors.Is(err, sql.ErrNoRows) || !copied.Valid {
		return fmt.Errorf("move: tenant %s has not been copied", tenant)
	}
	if err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE directory.tenant_region SET region = $2 WHERE tenant_id = $1`,
		`UPDATE pqr.webhook SET disabled_at = coalesce(disabled_at, now()) WHERE tenant_id = $1 AND $2 <> ''`,
		`UPDATE pqr.connector SET disabled_at = coalesce(disabled_at, now()) WHERE tenant_id = $1 AND $2 <> ''`,
		`UPDATE pqr.session SET revoked_at = coalesce(revoked_at, now()) WHERE user_id IN (SELECT id FROM pqr.app_user WHERE tenant_id = $1) AND $2 <> ''`,
	} {
		if _, err := tx.ExecContext(ctx, q, tenant, to); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE pqr.tenant_move SET switched_at = $2 WHERE tenant_id = $1`, tenant, now); err != nil {
		return err
	}
	return tx.Commit()
}

// PurgeAfter is how long the source keeps a moved tenant's rows.
const PurgeAfter = 7 * 24 * time.Hour

// Purge deletes a moved tenant's rows here once PurgeAfter has passed since
// the switch: its own rows; suppliers no other tenant here lists, with all
// their rows; passkeys no user here holds; and the content of its audit
// entries. Supplier data another tenant here lists stays.
func Purge(ctx context.Context, db *sql.DB, tenant string, now time.Time) (int, error) {
	tx, err := ownerTx(ctx, db, sql.LevelReadCommitted)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	var switched sql.NullTime
	var to string
	err = tx.QueryRowContext(ctx, `SELECT to_region, switched_at FROM pqr.tenant_move WHERE tenant_id = $1 FOR UPDATE`, tenant).Scan(&to, &switched)
	if errors.Is(err, sql.ErrNoRows) || !switched.Valid {
		return 0, fmt.Errorf("move: tenant %s has not been switched", tenant)
	}
	if err != nil {
		return 0, err
	}
	if now.Before(switched.Time.Add(PurgeAfter)) {
		return 0, fmt.Errorf("move: rows are kept until %s, seven days after the switch", switched.Time.Add(PurgeAfter).UTC().Format(time.RFC3339))
	}
	if r, err := residency.RegionOf(ctx, tx, tenant); err != nil {
		return 0, err
	} else if r != to {
		return 0, fmt.Errorf("move: the directory says %q, not %q: not purging", r, to)
	}
	var orphans []string
	rs, err := tx.QueryContext(ctx, `SELECT ts.supplier_id::text FROM pqr.tenant_supplier ts WHERE ts.tenant_id = $1
		AND NOT EXISTS (SELECT 1 FROM pqr.tenant_supplier o WHERE o.supplier_id = ts.supplier_id AND o.tenant_id <> $1)`, tenant)
	if err != nil {
		return 0, err
	}
	for rs.Next() {
		var s string
		if err := rs.Scan(&s); err != nil {
			rs.Close()
			return 0, err
		}
		orphans = append(orphans, s)
	}
	rs.Close()
	n := 0
	exec := func(q string, args ...any) error {
		res, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			return fmt.Errorf("move: purge: %w\n%s", err, q)
		}
		k, _ := res.RowsAffected()
		n += int(k)
		return nil
	}
	// The tenant's own rows, children first.
	for _, t := range []string{"dsync_hold", "dsync_event", "dsync_member", "dsync_user", "dsync_group_role", "dsync_group", "dsync_directory",
		"audit_destination", "custom_profile", "connector_vendor", "connector", "webhook_delivery", "webhook", "api_key", "export", "sso_connection", "tenant_domain", "rating_preview", "rating",
		"rating_snapshot", "campaign_item", "campaign", "release_grant", "challenge", "handshake_evidence", "offline_batch", "endpoint_role", "endpoint_exclusion",
		"data_flow", "idp", "endpoint", "tenant_supplier", "tenant_flag"} {
		if err := exec(`DELETE FROM pqr.`+t+` WHERE tenant_id = $1`, tenant); err != nil {
			return n, err
		}
	}
	if err := exec(`DELETE FROM pqr.session WHERE user_id IN (SELECT id FROM pqr.app_user WHERE tenant_id = $1)`, tenant); err != nil {
		return n, err
	}
	if err := exec(`DELETE FROM pqr.signin_token WHERE user_id IN (SELECT id FROM pqr.app_user WHERE tenant_id = $1)`, tenant); err != nil {
		return n, err
	}
	if err := exec(`DELETE FROM pqr.app_user WHERE tenant_id = $1`, tenant); err != nil {
		return n, err
	}
	if err := exec(`DELETE FROM pqr.tenant WHERE id = $1`, tenant); err != nil {
		return n, err
	}
	// Suppliers only this tenant listed, with everything they gave.
	for _, s := range orphans {
		for _, q := range []string{
			`DELETE FROM pqr.correction WHERE supplier_id = $1`, `DELETE FROM pqr.dispute_log WHERE supplier_id = $1`, `DELETE FROM pqr.dispute WHERE supplier_id = $1`,
			`DELETE FROM pqr.v3_grade WHERE pair_id IN (SELECT p.id FROM pqr.v3_pair p JOIN pqr.grade_queue q ON q.id = p.queue_id WHERE q.supplier_id = $1)`,
			`DELETE FROM pqr.v3_pair WHERE queue_id IN (SELECT id FROM pqr.grade_queue WHERE supplier_id = $1)`,
			`DELETE FROM pqr.agent_proposal WHERE supplier_id = $1`, `DELETE FROM pqr.agent_run WHERE supplier_id = $1`,
			`DELETE FROM pqr.verification WHERE supplier_id = $1`, `DELETE FROM pqr.contradiction WHERE supplier_id = $1`,
			`DELETE FROM pqr.grade_queue WHERE supplier_id = $1`, `DELETE FROM pqr.answer WHERE supplier_id = $1`,
			`DELETE FROM pqr.release_grant WHERE supplier_id = $1`, `DELETE FROM pqr.handshake_evidence WHERE supplier_id = $1`,
			`DELETE FROM pqr.offline_batch WHERE supplier_id = $1`,
			// Stage 6: its licences to platforms end here; platforms are
			// registered per stack, so it licenses them again where it lives.
			`DELETE FROM pqr.platform_grant WHERE supplier_id = $1`,
			`DELETE FROM pqr.challenge WHERE supplier_id = $1`, `DELETE FROM pqr.campaign_item WHERE supplier_id = $1`,
			`DELETE FROM pqr.campaign WHERE supplier_id = $1`, `DELETE FROM pqr.artefact WHERE supplier_id = $1`,
			`DELETE FROM pqr.idp WHERE supplier_id = $1`, `DELETE FROM pqr.endpoint_role WHERE endpoint_id IN (SELECT id FROM pqr.endpoint WHERE supplier_id = $1)`,
			`DELETE FROM pqr.endpoint WHERE supplier_id = $1`,
			`DELETE FROM pqr.session WHERE user_id IN (SELECT id FROM pqr.app_user WHERE supplier_id = $1)`,
			`DELETE FROM pqr.signin_token WHERE user_id IN (SELECT id FROM pqr.app_user WHERE supplier_id = $1)`,
			`DELETE FROM pqr.app_user WHERE supplier_id = $1`, `DELETE FROM pqr.supplier WHERE id = $1`,
		} {
			if err := exec(q, s); err != nil {
				return n, err
			}
		}
	}
	if err := exec(`DELETE FROM pqr.passkey WHERE email NOT IN (SELECT email FROM pqr.app_user)`); err != nil {
		return n, err
	}
	// Stage 6: the tenant's chain leaves this stack (it continues in the
	// other); the head stays, so it can never restart here.
	if err := exec(`SELECT set_config('pqr.audit_purge', $1, true)`, tenant); err != nil {
		return n, err
	}
	for _, q := range []string{`DELETE FROM audit.checkpoint WHERE tenant_id = $1`, `DELETE FROM audit.log WHERE tenant_id = $1`} {
		if err := exec(q, tenant); err != nil {
			return n, err
		}
	}
	// Stage 3's closed log keeps its links; the entries lose their content.
	if err := exec(`UPDATE pqr.audit_log SET tenant_id = NULL, supplier_id = NULL, actor = '', action = 'redacted', object = '', detail = '',
		redacted_at = $2 WHERE tenant_id = $1 AND redacted_at IS NULL`, tenant, now); err != nil {
		return n, err
	}
	if err := exec(`UPDATE pqr.tenant_move SET purged_at = $2 WHERE tenant_id = $1`, tenant, now); err != nil {
		return n, err
	}
	return n, tx.Commit()
}

// RunMove carries out "admin tenant move copy|switch|purge".
func RunMove(ctx context.Context, db *sql.DB, args []string, open func(ctx context.Context, dsn string) (*sql.DB, error), out io.Writer) error {
	usage := errors.New("tenant move copy -tenant ID -to DSN -by WHO | switch -tenant ID | purge -tenant ID")
	if len(args) == 0 {
		return usage
	}
	sub := args[0]
	fs := flag.NewFlagSet("tenant move "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	tenant := fs.String("tenant", "", "tenant id")
	to := fs.String("to", "", "the other stack's database (copy)")
	by := fs.String("by", "", "who is moving it")
	if err := fs.Parse(args[1:]); err != nil || *tenant == "" {
		return usage
	}
	now := time.Now()
	switch sub {
	case "copy":
		if *to == "" || *by == "" {
			return usage
		}
		dst, err := open(ctx, *to)
		if err != nil {
			return err
		}
		defer dst.Close()
		rep, err := Copy(ctx, db, dst, *tenant, *by, now)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "copied tenant %s from %s to %s; every table checked:\n", rep.Tenant, rep.From, rep.To)
		for _, s := range rep.Steps {
			if s.Rows == 0 {
				continue
			}
			state := "match"
			if !s.Match {
				state = fmt.Sprintf("%d kept as the destination had them", s.Rows-s.Inserted)
			}
			fmt.Fprintf(out, "  %-20s %6d rows  %s\n", s.Table, s.Rows, state)
		}
		fmt.Fprintf(out, "objects to copy between the regions' buckets:\n  %s\nnext: copy the objects, then admin tenant move switch -tenant %s\n",
			strings.Join(rep.Objects, "\n  "), rep.Tenant)
		return nil
	case "switch":
		if err := Switch(ctx, db, *tenant, now); err != nil {
			return err
		}
		fmt.Fprintf(out, "switched: the directory names the new region; rows here are kept until %s\n", now.Add(PurgeAfter).UTC().Format(time.RFC3339))
		return nil
	case "purge":
		n, err := Purge(ctx, db, *tenant, now)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "purged %d rows; the tenant's audit entries are redacted, the chain verifies\n", n)
		return nil
	}
	return usage
}
