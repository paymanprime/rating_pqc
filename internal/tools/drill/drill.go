// Package drill is the restore drill (Stage 5 plan, "Restore drills"; O-1,
// X-10, SOC-27): name a point, record every table's row count and checksum
// there, restore to it in a new instance, and compare; then the
// application's smoke tests run against the restored instance.
//
// In production the managed database restores to a time, not a named
// point, so the point is a moment with no writes: the runbook stops the
// services, "admin drill point" checks that nothing else is connected and
// records the checksums and the time, the services start again, and the
// database is restored to that time in a new instance, which "admin drill
// compare" checks. The rehearsal (Rehearse) does the same with a local
// PostgreSQL: a base backup, archived WAL, recovery to a named restore point.
package drill

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"
)

// Point is the state recorded at a restore point.
type Point struct {
	Name   string           `json:"name"`
	At     time.Time        `json:"at"`
	Tables map[string]Table `json:"tables"`
}

// Table is one table's row count and checksum.
type Table struct {
	Rows int64  `json:"rows"`
	MD5  string `json:"md5"`
}

// Schemas are where the application's data lives.
var Schemas = []string{"public", "pqr", "obs", "directory", "residency", "audit"}

// Checksums records every table in the schemas, in one snapshot: a row count
// and the MD5 of the rows' text forms in their sorted order (so the order
// rows sit on disk does not matter).
func Checksums(ctx context.Context, db *sql.DB, name string) (*Point, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	p := &Point{Name: name, Tables: map[string]Table{}}
	if err := tx.QueryRowContext(ctx, `SELECT now()`).Scan(&p.At); err != nil {
		return nil, err
	}
	rs, err := tx.QueryContext(ctx, `SELECT n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relkind IN ('r', 'p') AND n.nspname = ANY($1) AND NOT c.relispartition ORDER BY 1, 2`, pq.StringArray(Schemas))
	if err != nil {
		return nil, err
	}
	var names []string
	for rs.Next() {
		var s, t string
		if err := rs.Scan(&s, &t); err != nil {
			rs.Close()
			return nil, err
		}
		names = append(names, pq.QuoteIdentifier(s)+"."+pq.QuoteIdentifier(t))
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return nil, err
	}
	for _, n := range names {
		var t Table
		var sum sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT count(*), md5(string_agg(x::text, '|' ORDER BY x::text)) FROM `+n+` x`).Scan(&t.Rows, &sum); err != nil {
			return nil, fmt.Errorf("drill: %s: %w", n, err)
		}
		t.MD5 = sum.String
		p.Tables[n] = t
	}
	return p, nil
}

// Compare lists every difference between the recorded point and a restore.
func Compare(want, got *Point) []string {
	var d []string
	for n, w := range want.Tables {
		g, ok := got.Tables[n]
		switch {
		case !ok:
			d = append(d, n+": missing in the restore")
		case g.Rows != w.Rows:
			d = append(d, fmt.Sprintf("%s: %d rows, want %d", n, g.Rows, w.Rows))
		case g.MD5 != w.MD5:
			d = append(d, n+": checksum differs")
		}
	}
	for n := range got.Tables {
		if _, ok := want.Tables[n]; !ok {
			d = append(d, n+": in the restore, not at the point")
		}
	}
	sort.Strings(d)
	return d
}

// Quiet checks that no session but this one is connected to the database,
// so that the recorded point is the database at that time (the managed
// database restores to a time). RDS's own monitoring sessions (rdsadmin)
// do not write, and are not counted.
func Quiet(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) error {
	rs, err := db.QueryContext(ctx, `SELECT usename, coalesce(application_name, ''), state FROM pg_stat_activity
		WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'
		  AND usename IS DISTINCT FROM 'rdsadmin'`)
	if err != nil {
		return err
	}
	defer rs.Close()
	var others []string
	for rs.Next() {
		var u, app, st sql.NullString
		if err := rs.Scan(&u, &app, &st); err != nil {
			return err
		}
		others = append(others, fmt.Sprintf("%s (%s, %s)", u.String, app.String, st.String))
	}
	if err := rs.Err(); err != nil {
		return err
	}
	if len(others) > 0 {
		return fmt.Errorf("drill: other sessions are connected, so the point would not be a quiet moment: %s; stop the services first",
			strings.Join(others, "; "))
	}
	// A subscription applies the other stack's rows without a client
	// session; it must be disabled while the point is taken.
	subs, err := db.QueryContext(ctx, `SELECT subname FROM pg_subscription
		WHERE subenabled AND subdbid = (SELECT oid FROM pg_database WHERE datname = current_database()) ORDER BY 1`)
	if err != nil {
		return err
	}
	defer subs.Close()
	var on []string
	for subs.Next() {
		var n string
		if err := subs.Scan(&n); err != nil {
			return err
		}
		on = append(on, n)
	}
	if err := subs.Err(); err != nil {
		return err
	}
	if len(on) > 0 {
		return fmt.Errorf("drill: the subscription %s still applies the other stack's rows; ALTER SUBSCRIPTION ... DISABLE while the point is taken",
			strings.Join(on, ", "))
	}
	return nil
}

// Load reads a recorded point.
func Load(b []byte) (*Point, error) {
	var p Point
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	if len(p.Tables) == 0 {
		return nil, fmt.Errorf("drill: the point records no tables")
	}
	return &p, nil
}

// Smoke is the drill's step 5 (plan, "Restore drills"): the application's
// own checks on the restored instance, beyond equal checksums. Every
// migration this build carries is recorded as applied; every table in the
// tenant schema still forces row-level security; the application's roles
// exist; and the residency guard finds nothing. It returns what failed.
func Smoke(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, migrations []string, violations func(context.Context) ([]string, error)) ([]string, error) {
	var bad []string
	applied := map[string]bool{}
	rows, err := q.QueryContext(ctx, `SELECT name FROM public.schema_migration`)
	if err != nil {
		return nil, fmt.Errorf("drill: schema_migration: %w", err)
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		applied[n] = true
	}
	rows.Close()
	for _, m := range migrations {
		if !applied[m] {
			bad = append(bad, "migration not applied: "+m)
		}
	}
	rows, err = q.QueryContext(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'pqr' AND c.relkind IN ('r', 'p') AND NOT (c.relrowsecurity AND c.relforcerowsecurity) ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			rows.Close()
			return nil, err
		}
		bad = append(bad, "row-level security not forced: pqr."+t)
	}
	rows.Close()
	rows, err = q.QueryContext(ctx, `SELECT r FROM unnest(ARRAY['pqr_app', 'pqr_grader']) r WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r)`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			rows.Close()
			return nil, err
		}
		bad = append(bad, "role missing: "+r)
	}
	rows.Close()
	if violations != nil {
		v, err := violations(ctx)
		if err != nil {
			return nil, err
		}
		for _, x := range v {
			bad = append(bad, "residency: "+x)
		}
	}
	return bad, nil
}
