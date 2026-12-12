// Package residency keeps each tenant's data in its own region (Stage 5
// plan, "European deployment"). Each region's stack has its own database;
// the two share, by logical replication, only public observations (schema
// obs) and the directory of which region each tenant lives in (schema
// directory). Each stack publishes its own rows and subscribes to the
// other's with origin = none (PostgreSQL 16), so a replicated row is never
// sent back. The guard, residency.violations(), lists every way the
// configuration could let tenant data cross; CI and every deploy fail on any
// row.
package residency

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/paymanprime/rating_pqc/store"
)

// Stacks.
const (
	US = "us"
	EU = "eu"
)

// Publication is the one publication each stack makes: the shared tables by
// name, never a schema or all tables (the guard refuses those).
const Publication = "pqr_shared"

// SharedTables are the tables a stack publishes.
var SharedTables = []string{"obs.observation", "directory.tenant_region"}

// Valid reports a stack name.
func Valid(stack string) bool { return stack == US || stack == EU }

// Violation is one row of the guard.
type Violation struct {
	Problem, Detail string
}

func (v Violation) String() string { return v.Problem + ": " + v.Detail }

// Violations runs the guard.
func Violations(ctx context.Context, q store.Querier) ([]Violation, error) {
	rs, err := q.QueryContext(ctx, `SELECT problem, detail FROM residency.violations() ORDER BY problem, detail`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []Violation
	for rs.Next() {
		var v Violation
		if err := rs.Scan(&v.Problem, &v.Detail); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rs.Err()
}

// Stack is the stack this database is.
func Stack(ctx context.Context, q store.Querier) (string, error) {
	var s string
	err := q.QueryRowContext(ctx, `SELECT residency.stack()`).Scan(&s)
	return s, err
}

// RegionOf is the region a tenant lives in; "" for a tenant the directory
// does not know.
func RegionOf(ctx context.Context, q store.Querier, tenant string) (string, error) {
	var r sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT directory.region_of($1)`, tenant).Scan(&r); err != nil {
		return "", err
	}
	return r.String, nil
}

// Setup names this database's stack. Run once, as the owner, before any
// tenant is created there.
func Setup(ctx context.Context, db *sql.DB, stack string) error {
	if !Valid(stack) {
		return fmt.Errorf("residency: stack %q", stack)
	}
	_, err := db.ExecContext(ctx, `UPDATE residency.local SET stack = $1`, stack)
	return err
}

// Publish makes the publication of the shared tables, by name. Idempotent.
func Publish(ctx context.Context, db *sql.DB) error {
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_publication WHERE pubname = $1`, Publication).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		_, err := db.ExecContext(ctx, `ALTER PUBLICATION `+Publication+` SET TABLE `+strings.Join(SharedTables, ", "))
		return err
	}
	_, err := db.ExecContext(ctx, `CREATE PUBLICATION `+Publication+` FOR TABLE `+strings.Join(SharedTables, ", "))
	return err
}

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,40}$`)

// Subscribe subscribes to the other stack's publication, with origin =
// none so that rows this stack received are never forwarded back. The
// connection string carries the replication role's credentials; it is
// passed through a placeholder-free statement, so it is checked for quotes.
func Subscribe(ctx context.Context, db *sql.DB, name, conninfo string, copyData bool) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("residency: subscription name %q", name)
	}
	if strings.ContainsAny(conninfo, "'\\\x00") {
		return errors.New("residency: the connection string may not contain quotes or backslashes")
	}
	_, err := db.ExecContext(ctx, fmt.Sprintf(`CREATE SUBSCRIPTION %s CONNECTION '%s' PUBLICATION %s WITH (origin = none, copy_data = %v)`,
		name, conninfo, Publication, copyData))
	return err
}

// ReplicationRole is the login role the other stack's subscription connects
// as (Stage 5 plan, "Database settings"): it may replicate and read the
// shared tables, and nothing else (the guard's sixth check). Made or
// updated by the migrate step when PQR_DB_REPLICATION_PASSWORD is set.
const ReplicationRole = "pqr_replication"

// Role creates the replication role, or sets its password. On RDS the
// replication attribute is granted through rds_replication; elsewhere the
// role gets REPLICATION directly (which needs a superuser).
func Role(ctx context.Context, db *sql.DB, password string) error {
	if len(password) < 20 {
		return errors.New("residency: the replication role's password is too short")
	}
	var exists, rds bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1),
	    EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rds_replication')`, ReplicationRole).Scan(&exists, &rds); err != nil {
		return err
	}
	verb := "ALTER"
	if !exists {
		verb = "CREATE"
	}
	var stmt string
	if err := db.QueryRowContext(ctx, `SELECT format('%s ROLE %I LOGIN NOINHERIT PASSWORD %L', $1::text, $2::text, $3::text)`,
		verb, ReplicationRole, password).Scan(&stmt); err != nil {
		return err
	}
	stmts := []string{stmt}
	if rds {
		stmts = append(stmts, `GRANT rds_replication TO `+ReplicationRole)
	} else {
		stmts = append(stmts, `ALTER ROLE `+ReplicationRole+` REPLICATION`)
	}
	stmts = append(stmts, `GRANT USAGE ON SCHEMA obs, directory TO `+ReplicationRole,
		`GRANT SELECT ON `+strings.Join(SharedTables, ", ")+` TO `+ReplicationRole)
	for _, s := range stmts {
		if _, err := db.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("residency: replication role: %w", err)
		}
	}
	return nil
}
