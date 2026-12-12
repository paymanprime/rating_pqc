package app

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Stage 5, method 1.1: the identity providers whose token-signing keys a
// supplier's rating reads, and the rating previewed under a coming method.

func (s *Server) idpRoutes() []Route {
	return []Route{
		{"POST", "/app/suppliers/{id}/idps", BuyerWrite, "", s.idpDeclare},
		{"POST", "/app/idps/{id}/remove", BuyerWrite, "", s.idpRemove},
	}
}

type idpRow struct {
	ID, Kind, URL, Entity, Source string
	Declared                      bool
	Summary                       string
	ObservedAt                    sql.NullTime
}

// loadIdPs lists the providers the caller sees for a supplier, with what
// monitoring last confirmed of each.
func loadIdPs(tx *sql.Tx, supplier string) ([]idpRow, error) {
	rs, err := tx.Query(`SELECT i.id::text, i.kind, i.url, i.entity, i.source, i.tenant_id IS NOT NULL, os.majority, os.observed_at
		FROM pqr.idp i
		LEFT JOIN pqr.target t ON t.protocol = i.kind AND t.entity = i.entity AND rtrim('https://' || t.host || t.path, '/') = rtrim(i.url, '/')
		LEFT JOIN pqr.observation_state os ON os.target_id = t.id
		WHERE i.supplier_id = $1 AND i.removed_at IS NULL ORDER BY i.tenant_id NULLS LAST, i.kind, i.url`, supplier)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []idpRow
	for rs.Next() {
		var r idpRow
		var majority []byte
		if err := rs.Scan(&r.ID, &r.Kind, &r.URL, &r.Entity, &r.Source, &r.Declared, &majority, &r.ObservedAt); err != nil {
			return nil, err
		}
		r.Summary = "not observed yet"
		if len(majority) > 0 {
			var o monitor.Obs
			if json.Unmarshal(majority, &o) == nil && o.Summary != "" {
				r.Summary = o.Summary
			}
		}
		out = append(out, r)
	}
	return out, rs.Err()
}

type previewRow struct {
	Method, Band  string
	Score, Lo, Hi float64
	From          time.Time
}

// loadPreview is the latest rating under a coming method, while its notice runs.
func loadPreview(tx *sql.Tx, tenant, supplier string, now time.Time) (*previewRow, error) {
	var p previewRow
	err := tx.QueryRow(`SELECT method, band, score::float8, lo::float8, hi::float8, in_force_from FROM pqr.rating_preview
		WHERE tenant_id = $1 AND supplier_id = $2 AND in_force_from > $3 ORDER BY in_force_from DESC LIMIT 1`, tenant, supplier, now).
		Scan(&p.Method, &p.Band, &p.Score, &p.Lo, &p.Hi, &p.From)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// idpDeclare records an identity provider the buyer's staff use for this
// supplier: an OpenID issuer, or SAML metadata on the supplier's domain
// (and, for a federation file, the entity). A declared provider counts at
// its full role weight from method 1.1.
func (s *Server) idpDeclare(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return ErrNotFound
	}
	kind := c.R.PostFormValue("kind")
	entity := strings.TrimSpace(c.R.PostFormValue("entity"))
	if kind != "oidc" && kind != "saml" {
		return Bad("Choose OpenID Connect or SAML.")
	}
	u, ok := monitor.ProviderURL(c.R.PostFormValue("url"))
	if !ok {
		return Bad("The address should be an https:// URL with a host name, such as https://login.example.com or https://idp.example.com/saml/metadata.")
	}
	if kind == "oidc" {
		u = strings.TrimRight(u, "/")
		entity = ""
	}
	if len(entity) > 1024 || strings.ContainsFunc(entity, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return Bad("The entity ID is too long or has control characters.")
	}
	err := c.Tx(func(tx *sql.Tx) error {
		var domain string
		if err := tx.QueryRow(`SELECT s.domain FROM pqr.tenant_supplier ts JOIN pqr.supplier s ON s.id = ts.supplier_id
			WHERE ts.tenant_id = $1 AND ts.supplier_id = $2`, c.P.Tenant, id).Scan(&domain); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if kind == "saml" && !onDomain(u, domain) {
			return Bad("SAML metadata is read only from the supplier's own domain, %s.", domain)
		}
		_, err := tx.Exec(`INSERT INTO pqr.idp (supplier_id, tenant_id, kind, url, entity, source) VALUES ($1, $2, $3, $4, $5, 'buyer')
			ON CONFLICT (supplier_id, tenant_id, kind, url, entity) DO UPDATE SET removed_at = NULL`, id, c.P.Tenant, kind, u, entity)
		if err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "idp.declare", "supplier:"+id, kind+" "+u)
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/suppliers/"+id, "Recorded. Monitoring reads the provider's keys from tomorrow.")
}

func onDomain(u, domain string) bool {
	h, _, _ := strings.Cut(strings.TrimPrefix(u, "https://"), "/")
	h, _, _ = strings.Cut(h, "?")
	return h == domain || strings.HasSuffix(h, "."+domain)
}

func (s *Server) idpRemove(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return ErrNotFound
	}
	var sup string
	err := c.Tx(func(tx *sql.Tx) error {
		err := tx.QueryRow(`UPDATE pqr.idp SET removed_at = now() WHERE id = $1 AND tenant_id = $2 AND removed_at IS NULL
			RETURNING supplier_id::text`, id, c.P.Tenant).Scan(&sup)
		if errors.Is(err, sql.ErrNoRows) {
			return Bad("Only a provider you declared can be removed.")
		}
		if err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "idp.remove", "idp:"+id, "")
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/suppliers/"+sup, "Removed.")
}
