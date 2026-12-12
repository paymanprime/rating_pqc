package app

import (
	"database/sql"
	"errors"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/tenancy"
)

// Licensing to platforms (Stage 6 plan, "The data API for platforms"; D-1):
// in its portal a supplier names a rating or risk platform and what it may
// read: all its graded evidence and the observations of its public and
// declared endpoints, or chosen documents and the grades that rely on
// them. It revokes at any time; the platform's next request no longer sees
// it, and the platform's revocation feed tells it what to delete.
func (s *Server) platformRoutes() []Route {
	return []Route{
		{"POST", "/portal/platform-grants", SupplierWho, "", s.platformGrant},
		{"POST", "/portal/platform-grants/{id}/revoke", SupplierWho, "", s.platformRevoke},
	}
}

type platformRow struct{ ID, Name, Description string }

type platformGrantRow struct {
	ID, Platform, Document string
	At                     time.Time
	Revoked                sql.NullTime
}

type docRow struct{ ID, Filename string }

func (s *Server) loadPlatformGrants(c *Call, tx *sql.Tx, p *grantsPage) error {
	rs, err := tx.Query(`SELECT id::text, name, description FROM pqr.platform WHERE disabled_at IS NULL ORDER BY name`)
	if err != nil {
		return err
	}
	for rs.Next() {
		var r platformRow
		if err := rs.Scan(&r.ID, &r.Name, &r.Description); err != nil {
			rs.Close()
			return err
		}
		p.Platforms = append(p.Platforms, r)
	}
	rs.Close()
	rs, err = tx.Query(`SELECT g.id::text, coalesce(pl.name, ''), coalesce(a.filename, ''), g.granted_at, g.revoked_at
		FROM pqr.platform_grant g LEFT JOIN pqr.platform pl ON pl.id = g.platform_id LEFT JOIN pqr.artefact a ON a.id = g.artefact_id
		WHERE g.supplier_id = $1 ORDER BY g.revoked_at IS NOT NULL, g.granted_at DESC`, c.P.Supplier)
	if err != nil {
		return err
	}
	for rs.Next() {
		var r platformGrantRow
		if err := rs.Scan(&r.ID, &r.Platform, &r.Document, &r.At, &r.Revoked); err != nil {
			rs.Close()
			return err
		}
		p.Licensed = append(p.Licensed, r)
	}
	rs.Close()
	rs, err = tx.Query(`SELECT id::text, filename FROM pqr.artefact WHERE supplier_id = $1 AND state = 'converted' ORDER BY created_at DESC`, c.P.Supplier)
	if err != nil {
		return err
	}
	defer rs.Close()
	for rs.Next() {
		var r docRow
		if err := rs.Scan(&r.ID, &r.Filename); err != nil {
			return err
		}
		p.Documents = append(p.Documents, r)
	}
	return rs.Err()
}

// platformGrant licenses a platform: scope all, or the documents ticked.
func (s *Server) platformGrant(c *Call) error {
	if err := c.R.ParseForm(); err != nil {
		return Bad("The form could not be read.")
	}
	plat, scope := c.R.PostFormValue("platform"), c.R.PostFormValue("scope")
	docs := c.R.PostForm["document"]
	if !uuidLike(plat) || (scope != "all" && scope != "documents") || (scope == "documents" && len(docs) == 0) || len(docs) > 200 {
		return Bad("Choose a platform, and all your graded evidence or at least one document.")
	}
	for _, d := range docs {
		if !uuidLike(d) {
			return Bad("Choose documents from your uploads.")
		}
	}
	if scope == "all" {
		docs = []string{""}
	}
	var name string
	err := c.Tx(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT name FROM pqr.platform WHERE id = $1 AND disabled_at IS NULL`, plat).Scan(&name); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return Bad("Choose a platform from the list.")
			}
			return err
		}
		for _, d := range docs {
			_, err := tx.Exec(`INSERT INTO pqr.platform_grant (supplier_id, platform_id, artefact_id, granted_by) VALUES ($1, $2, NULLIF($3, '')::uuid, $4)`,
				c.P.Supplier, plat, d, c.P.User)
			var pe *pq.Error
			switch {
			case errors.As(err, &pe) && pe.Code == "23505":
				return Bad("%s already has that.", name)
			case errors.As(err, &pe) && (pe.Code == "42501" || pe.Code == "23503"):
				return Bad("Choose documents from your uploads.")
			case err != nil:
				return err
			}
		}
		what := "all graded evidence and observations"
		if scope == "documents" {
			what = plural(len(docs), "document")
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "platform.grant", "platform:"+plat, what)
	})
	if err != nil {
		return err
	}
	return c.redirect("/portal/grants", name+" may now read what you chose, until you revoke it.")
}

func (s *Server) platformRevoke(c *Call) error {
	id := c.R.PathValue("id")
	err := c.Tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE pqr.platform_grant SET revoked_at = now(), revoked_by = $3 WHERE id = $1 AND supplier_id = $2 AND revoked_at IS NULL`,
			id, c.P.Supplier, c.P.User)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "platform.revoke", "platform_grant:"+id, "")
	})
	if err != nil {
		return err
	}
	return c.redirect("/portal/grants", "Revoked. The platform's next request no longer sees it; it must delete what it holds within 30 days.")
}
