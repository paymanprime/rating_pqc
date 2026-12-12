// Package tenants is the operators' tool for buyer organisations (Stage 3
// plan, "Release": a tenant is created by hand, and each feature is
// switched on for it by flag). It runs as the master user, acting as
// pqr_owner, and audit-logs every change with who made it and why.
//
//	admin tenant list
//	admin tenant create -name NAME -owner EMAIL [-profile P] -by WHO -reason WHY
//	admin tenant flag -tenant ID -flag NAME -on|-off -by WHO -reason WHY   NAME is one of Flags
//	admin tenant owner -tenant ID -email EMAIL -by WHO -reason WHY   add an owner (the first sign-in link is requested by them)
//	admin tenant sso -tenant ID -connection CONN -organization ORG [-groups '{"Group": "owner"}'] [-default viewer] -by WHO -reason WHY
//	                                                                 map a broker connection to the tenant (Stage 4)
package tenants

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/store"
)

// Flags are the per-tenant features.
var Flags = []string{"import", "campaigns", "monitoring", "ratings", "evidence", "handshake", "exports", "api", "sso", "method10", "connector", "profiles", "dsync", "audit_export", "onprem"}

// Run carries out one tenant command.
func Run(ctx context.Context, db *sql.DB, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("tenant list | create | flag | owner | sso | move")
	}
	sub := args[0]
	if sub == "move" {
		return RunMove(ctx, db, args[1:], store.Open, out)
	}
	fs := flag.NewFlagSet("tenant "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := fs.String("name", "", "organisation name")
	owner := fs.String("owner", "", "first owner's email")
	email := fs.String("email", "", "email")
	profile := fs.String("profile", score.DefaultProfile, "scoring profile")
	tenant := fs.String("tenant", "", "tenant id")
	fl := fs.String("flag", "", "feature flag")
	on := fs.Bool("on", false, "switch on")
	off := fs.Bool("off", false, "switch off")
	conn := fs.String("connection", "", "the broker's connection id")
	org := fs.String("organization", "", "the broker's organization id")
	groups := fs.String("groups", "{}", "JSON: identity-provider group -> owner, analyst or viewer")
	def := fs.String("default", "viewer", "the role for a group the map does not name: viewer or analyst")
	by := fs.String("by", "", "who is making the change")
	reason := fs.String("reason", "", "why")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if sub != "list" && (*by == "" || *reason == "") {
		return errors.New("-by WHO and -reason WHY are required")
	}
	actor := "admin:" + *by
	switch sub {
	case "list":
		return list(ctx, db, out)
	case "create":
		*owner = strings.ToLower(strings.TrimSpace(*owner))
		if strings.TrimSpace(*name) == "" || !strings.Contains(*owner, "@") {
			return errors.New("tenant create -name NAME -owner EMAIL -by WHO -reason WHY")
		}
		if _, err := score.LookupProfile(*profile); err != nil {
			return fmt.Errorf("profile %q: %w (one of %s)", *profile, err, strings.Join(score.ProfileNames(), ", "))
		}
		var id string
		err := asOwner(ctx, db, func(tx *sql.Tx) error {
			if err := tx.QueryRowContext(ctx, `INSERT INTO pqr.tenant (name, profile) VALUES ($1, $2) RETURNING id::text`, strings.TrimSpace(*name), *profile).Scan(&id); err != nil {
				return err
			}
			for _, f := range Flags {
				if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) VALUES ($1, $2, false, $3)`, id, f, actor); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.app_user (email, tenant_id, role) VALUES ($1, $2, 'owner')`, *owner, id); err != nil {
				return err
			}
			return audit(ctx, tx, id, actor, "tenant.create", "tenant:"+id, fmt.Sprintf("%s; owner %s; profile %s; %s", *name, *owner, *profile, *reason))
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%s\nEvery feature is off. Switch them on with: admin tenant flag -tenant %s -flag import -on ...\n", id, id)
		return nil
	case "flag":
		if *tenant == "" || *on == *off || !contains(Flags, *fl) {
			return fmt.Errorf("tenant flag -tenant ID -flag %s -on|-off -by WHO -reason WHY", strings.Join(Flags, "|"))
		}
		return asOwner(ctx, db, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) SELECT id, $2, $3, $4 FROM pqr.tenant WHERE id = $1
				ON CONFLICT (tenant_id, flag) DO UPDATE SET enabled = EXCLUDED.enabled, changed_by = EXCLUDED.changed_by, changed_at = now()`, *tenant, *fl, *on, actor)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return errors.New("no such tenant")
			}
			return audit(ctx, tx, *tenant, actor, "flag."+*fl, "tenant:"+*tenant, fmt.Sprintf("on %v; %s", *on, *reason))
		})
	case "owner":
		*email = strings.ToLower(strings.TrimSpace(*email))
		if *tenant == "" || !strings.Contains(*email, "@") {
			return errors.New("tenant owner -tenant ID -email EMAIL -by WHO -reason WHY")
		}
		return asOwner(ctx, db, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.app_user (email, tenant_id, role) VALUES ($1, $2, 'owner')
				ON CONFLICT (tenant_id, email) WHERE tenant_id IS NOT NULL DO UPDATE SET role = 'owner', removed_at = NULL`, *email, *tenant); err != nil {
				return err
			}
			return audit(ctx, tx, *tenant, actor, "user.owner", "tenant:"+*tenant, *email+"; "+*reason)
		})
	case "sso":
		var m map[string]string
		if err := json.Unmarshal([]byte(*groups), &m); err != nil {
			return fmt.Errorf("-groups: %w", err)
		}
		for g, r := range m {
			if r != "owner" && r != "analyst" && r != "viewer" {
				return fmt.Errorf("-groups: %s maps to %q, not owner, analyst or viewer", g, r)
			}
		}
		if *tenant == "" || !strings.HasPrefix(*conn, "conn_") || !strings.HasPrefix(*org, "org_") || (*def != "viewer" && *def != "analyst") {
			return errors.New("tenant sso -tenant ID -connection conn_... -organization org_... [-groups JSON] [-default viewer|analyst] -by WHO -reason WHY")
		}
		return asOwner(ctx, db, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.sso_connection (id, tenant_id, organization_id, role_groups, default_role) VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (id) DO UPDATE SET organization_id = EXCLUDED.organization_id, role_groups = EXCLUDED.role_groups,
				  default_role = EXCLUDED.default_role, disabled_at = NULL WHERE sso_connection.tenant_id = EXCLUDED.tenant_id`,
				*conn, *tenant, *org, *groups, *def); err != nil {
				return err
			}
			return audit(ctx, tx, *tenant, actor, "sso.connection", "tenant:"+*tenant, fmt.Sprintf("%s (%s), groups %s, default %s; %s", *conn, *org, *groups, *def, *reason))
		})
	}
	return fmt.Errorf("unknown tenant command %q", sub)
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// asOwner runs f as pqr_owner, the role the row-level policies let through
// for operators' tools.
func asOwner(ctx context.Context, db *sql.DB, f func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE pqr_owner`); err != nil {
		return err
	}
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func audit(ctx context.Context, tx *sql.Tx, tenant, actor, action, object, detail string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO pqr.audit_log (tenant_id, actor, action, object, detail, prev, hash) VALUES ($1, $2, $3, $4, $5, '', '')`,
		tenant, actor, action, object, detail)
	return err
}

func list(ctx context.Context, db *sql.DB, out io.Writer) error {
	var rows []struct {
		id, name, profile, flags string
		users, suppliers         int
		at                       time.Time
	}
	err := asOwner(ctx, db, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT t.id::text, t.name, t.profile, t.created_at,
			coalesce((SELECT string_agg(flag, ',' ORDER BY flag) FROM pqr.tenant_flag f WHERE f.tenant_id = t.id AND f.enabled), ''),
			(SELECT count(*) FROM pqr.app_user u WHERE u.tenant_id = t.id AND u.removed_at IS NULL),
			(SELECT count(*) FROM pqr.tenant_supplier s WHERE s.tenant_id = t.id)
			FROM pqr.tenant t ORDER BY t.created_at`)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var x struct {
				id, name, profile, flags string
				users, suppliers         int
				at                       time.Time
			}
			if err := rs.Scan(&x.id, &x.name, &x.profile, &x.at, &x.flags, &x.users, &x.suppliers); err != nil {
				return err
			}
			rows = append(rows, x)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "id\tname\tprofile\tflags on\tusers\tsuppliers\tcreated")
	for _, r := range rows {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%s\n", r.id, r.name, r.profile, r.flags, r.users, r.suppliers, r.at.UTC().Format("2006-01-02"))
	}
	return w.Flush()
}
