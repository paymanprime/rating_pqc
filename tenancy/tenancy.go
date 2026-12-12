// Package tenancy runs database work as a principal (Stage 3 plan, "Identity
// and tenancy").
//
// Isolation is the database's job: the application connects as pqr_app, which
// cannot bypass row security, and every table in the pqr schema is under
// forced row security. This package's job is the other half: every
// transaction starts by setting who it acts for, local to the transaction, so
// nothing survives into the next use of a pooled connection. A transaction
// with no principal sees no rows.
package tenancy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
)

// Role is what a principal may do (Stage 3 plan, Table "Roles in R1").
type Role string

const (
	Owner    Role = "owner"    // a buyer's owner: everything in the tenant, users and the audit log included
	Analyst  Role = "analyst"  // suppliers, campaigns, triage; no user management
	Viewer   Role = "viewer"   // read only
	Supplier Role = "supplier" // a supplier contact
	System   Role = "system"   // the worker, for one tenant at a time
	Service  Role = "service"  // the worker's cross-tenant monitoring and mail steps
)

// BuyerRoles are the roles of a tenant's own users.
var BuyerRoles = []Role{Owner, Analyst, Viewer}

// Principal is who a transaction acts for.
type Principal struct {
	Tenant   string // tenant id, for a buyer's user or the worker acting for a tenant
	Supplier string // supplier id, for a supplier contact
	User     string // app_user id, when a person is acting
	Role     Role
	Actor    string // written to the audit log: "user:<id>", "worker", "signer:<name>"
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Validate refuses a principal that does not match its role's shape, so a
// bug cannot set, say, a supplier contact with a tenant.
func (p Principal) Validate() error {
	for _, id := range []string{p.Tenant, p.Supplier, p.User} {
		if id != "" && !uuidRE.MatchString(id) {
			return fmt.Errorf("tenancy: %q is not an id", id)
		}
	}
	switch p.Role {
	case Owner, Analyst, Viewer, System:
		if p.Tenant == "" || p.Supplier != "" {
			return fmt.Errorf("tenancy: role %s acts for a tenant", p.Role)
		}
	case Supplier:
		if p.Supplier == "" || p.Tenant != "" {
			return errors.New("tenancy: a supplier contact acts for a supplier")
		}
	case Service:
		if p.Tenant != "" || p.Supplier != "" {
			return errors.New("tenancy: the service role acts for no tenant")
		}
	default:
		return fmt.Errorf("tenancy: role %q", p.Role)
	}
	if p.Actor == "" {
		return errors.New("tenancy: no actor")
	}
	return nil
}

// ErrNoPrincipal is returned for a zero principal.
var ErrNoPrincipal = errors.New("tenancy: no principal")

// Set sets the principal for the rest of tx.
func Set(ctx context.Context, tx *sql.Tx, p Principal) error {
	if p == (Principal{}) {
		return ErrNoPrincipal
	}
	if err := p.Validate(); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `SELECT set_config('app.tenant_id', $1, true), set_config('app.supplier_id', $2, true),
		set_config('app.role', $3, true), set_config('app.user_id', $4, true), set_config('app.actor', $5, true)`,
		p.Tenant, p.Supplier, string(p.Role), p.User, p.Actor)
	return err
}

// Tx runs f in a transaction acting as p, committing if f returns nil.
func Tx(ctx context.Context, db *sql.DB, p Principal, f func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := Set(ctx, tx, p); err != nil {
		tx.Rollback() //nolint:errcheck
		return err
	}
	if err := f(tx); err != nil {
		tx.Rollback() //nolint:errcheck
		return err
	}
	return tx.Commit()
}

// PlatformChain is the audit chain of records that concern no tenant: a
// supplier contact's actions and the signer's grades (Stage 6).
const PlatformChain = "00000000-0000-0000-0000-000000000000"

// Audit appends to the audit log as the transaction's principal: to its
// tenant's chain, or for a supplier contact to the platform chain under its
// supplier. The database chains the entry to the one before it (Stage 6:
// one chain per tenant, audit.log).
func Audit(ctx context.Context, tx *sql.Tx, p Principal, action, object, detail string) error {
	chain := p.Tenant
	if chain == "" {
		chain = PlatformChain
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO audit.log (tenant_id, supplier_id, actor, action, object, detail)
		VALUES ($1::uuid, NULLIF($2, '')::uuid, $3, $4, $5, $6)`,
		chain, p.Supplier, p.Actor, action, object, detail)
	return err
}

// ForTenant is the worker acting for one tenant.
func ForTenant(tenant string) Principal {
	return Principal{Tenant: tenant, Role: System, Actor: "worker"}
}

// Service is the worker's cross-tenant principal.
var ServicePrincipal = Principal{Role: Service, Actor: "worker"}
