package app

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/tenancy"
	"github.com/paymanprime/rating_pqc/web/api/apiauth"
	"github.com/paymanprime/rating_pqc/webhook"
)

// API keys and webhooks (Stage 4 plan, "API, keys and webhooks"): the
// tenant's owners make, rotate and revoke them. A key or a webhook secret is
// shown once, on the page that made it, and never again.
func (s *Server) apiRoutes() []Route {
	return []Route{
		{"GET", "/app/settings/api", OwnerOnly, "api", s.apiSettings},
		{"POST", "/app/settings/api/keys", OwnerOnly, "api", s.apiKeyCreate},
		{"POST", "/app/settings/api/keys/{kid}/rotate", OwnerOnly, "api", s.apiKeyRotate},
		{"POST", "/app/settings/api/keys/{kid}/revoke", OwnerOnly, "api", s.apiKeyRevoke},
		{"POST", "/app/settings/api/keys/{kid}/service", OwnerOnly, "api", s.apiKeyService},
		{"POST", "/app/settings/api/webhooks", OwnerOnly, "api", s.webhookCreate},
		{"POST", "/app/settings/api/webhooks/{id}/rotate", OwnerOnly, "api", s.webhookRotate},
		{"POST", "/app/settings/api/webhooks/{id}/disable", OwnerOnly, "api", s.webhookDisable},
	}
}

// RotateGrace is how long a rotated key keeps working.
const RotateGrace = 24 * time.Hour

type apiKeyRow struct {
	ID, Name, Scopes, Creator  string
	Created                    time.Time
	Expires, Revoked, LastUsed sql.NullTime
	Live                       bool
	Service                    bool // the organisation's: survives its creator leaving
}

type webhookRow struct {
	ID, URL, Events   string
	Created           time.Time
	Rotated, Disabled sql.NullTime
}

type deliveryRow struct {
	ID, Event, Error  string
	Created           time.Time
	Attempts          int
	Status            sql.NullInt64
	Delivered, Failed sql.NullTime
}

type apiPage struct {
	Keys       []apiKeyRow
	Webhooks   []webhookRow
	Deliveries []deliveryRow
	Events     []string
	NewToken   string // shown once
	NewSecret  string // shown once
	NewFor     string
}

func (s *Server) loadAPIPage(c *Call, p *apiPage) error {
	p.Events = webhook.Events
	return c.Tx(func(tx *sql.Tx) error {
		rs, err := tx.Query(`SELECT k.id, k.name, array_to_string(k.scopes, ', '), k.created_at, k.expires_at, k.revoked_at, k.last_used_at,
			  k.service, coalesce(u.email, '')
			FROM pqr.api_key k LEFT JOIN pqr.app_user u ON u.id = k.created_by WHERE k.tenant_id = $1 ORDER BY k.created_at DESC`, c.P.Tenant)
		if err != nil {
			return err
		}
		now := s.now()
		for rs.Next() {
			var k apiKeyRow
			if err := rs.Scan(&k.ID, &k.Name, &k.Scopes, &k.Created, &k.Expires, &k.Revoked, &k.LastUsed, &k.Service, &k.Creator); err != nil {
				rs.Close()
				return err
			}
			k.Live = !k.Revoked.Valid && (!k.Expires.Valid || k.Expires.Time.After(now))
			p.Keys = append(p.Keys, k)
		}
		rs.Close()
		rs, err = tx.Query(`SELECT id::text, url, array_to_string(events, ', '), created_at, rotated_at, disabled_at FROM pqr.webhook
			WHERE tenant_id = $1 ORDER BY created_at DESC`, c.P.Tenant)
		if err != nil {
			return err
		}
		for rs.Next() {
			var w webhookRow
			if err := rs.Scan(&w.ID, &w.URL, &w.Events, &w.Created, &w.Rotated, &w.Disabled); err != nil {
				rs.Close()
				return err
			}
			p.Webhooks = append(p.Webhooks, w)
		}
		rs.Close()
		rs, err = tx.Query(`SELECT id, event, coalesce(last_error, ''), created_at, attempts, last_status, delivered_at, failed_at
			FROM pqr.webhook_delivery WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 50`, c.P.Tenant)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var d deliveryRow
			if err := rs.Scan(&d.ID, &d.Event, &d.Error, &d.Created, &d.Attempts, &d.Status, &d.Delivered, &d.Failed); err != nil {
				return err
			}
			p.Deliveries = append(p.Deliveries, d)
		}
		return rs.Err()
	})
}

func (s *Server) apiSettings(c *Call) error {
	var p apiPage
	if err := s.loadAPIPage(c, &p); err != nil {
		return err
	}
	return c.render("api_settings", "API and webhooks", p)
}

// newKey makes and stores a key; the token is returned once. A service key
// belongs to the organisation and survives its creator's removal; any other
// key is revoked with its creator (Stage 6, directory sync).
func (s *Server) newKey(c *Call, tx *sql.Tx, name string, scopes []string, ttl time.Duration, service bool) (string, string, error) {
	tok, k, err := apiauth.NewKey(s.regionLocal(), c.P.Tenant, scopes, ttl, s.now())
	if err != nil {
		return "", "", err
	}
	var expires any
	if ttl > 0 {
		expires = k.Expires
	}
	if _, err := tx.Exec(`INSERT INTO pqr.api_key (id, tenant_id, name, scopes, secret_sha256, created_by, expires_at, service) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		k.ID, c.P.Tenant, name, pq.StringArray(scopes), k.Hash[:], c.P.User, expires, service); err != nil {
		return "", "", err
	}
	kind := "personal"
	if service {
		kind = "service"
	}
	return tok, k.ID, tenancy.Audit(c.R.Context(), tx, c.P, "api_key.create", "api_key:"+k.ID, name+" ("+strings.Join(scopes, ", ")+"; "+kind+")")
}

func (s *Server) apiKeyCreate(c *Call) error {
	name := strings.TrimSpace(c.R.PostFormValue("name"))
	if name == "" || len(name) > 100 {
		return Bad("Name the key, in at most 100 characters: it is how you will recognise it.")
	}
	scopes := []string{"read"}
	switch c.R.PostFormValue("scope") {
	case "write":
		scopes = []string{"write"}
	case "audit": // Stage 6: a SIEM's key, for the audit-log export alone
		scopes = []string{"audit"}
	}
	days, err := strconv.Atoi(c.R.PostFormValue("days"))
	if err != nil || (days != 0 && days != 30 && days != 90 && days != 365) {
		return Bad("Choose how long the key lasts.")
	}
	p := apiPage{}
	err = c.Tx(func(tx *sql.Tx) error {
		var err error
		p.NewToken, p.NewFor, err = s.newKey(c, tx, name, scopes, time.Duration(days)*24*time.Hour, c.R.PostFormValue("service") != "")
		return err
	})
	if err != nil {
		return err
	}
	if err := s.loadAPIPage(c, &p); err != nil {
		return err
	}
	return c.render("api_settings", "API and webhooks", p)
}

func validKeyID(id string) bool { return apiauth.ValidID(id) }

// apiKeyRotate makes a new key with the same name and scope; the old one
// keeps working for a day, so the systems that use it can move over.
func (s *Server) apiKeyRotate(c *Call) error {
	id := c.R.PathValue("kid")
	if !validKeyID(id) {
		return ErrNotFound
	}
	p := apiPage{}
	err := c.Tx(func(tx *sql.Tx) error {
		var name string
		var scopes pq.StringArray
		var expires sql.NullTime
		var service bool
		if err := tx.QueryRow(`SELECT name, scopes, expires_at, service FROM pqr.api_key WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL
			AND (expires_at IS NULL OR expires_at > now())`, id, c.P.Tenant).Scan(&name, &scopes, &expires, &service); err != nil {
			return err
		}
		ttl := time.Duration(0)
		if expires.Valid {
			ttl = 90 * 24 * time.Hour
		}
		grace := s.now().Add(RotateGrace)
		if !expires.Valid || expires.Time.After(grace) {
			if _, err := tx.Exec(`UPDATE pqr.api_key SET expires_at = $2 WHERE id = $1`, id, grace); err != nil {
				return err
			}
		}
		var err error
		if p.NewToken, p.NewFor, err = s.newKey(c, tx, name, scopes, ttl, service); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "api_key.rotate", "api_key:"+id, "replaced by "+p.NewFor+"; works until "+grace.UTC().Format(time.RFC3339))
	})
	if err != nil {
		return err
	}
	if err := s.loadAPIPage(c, &p); err != nil {
		return err
	}
	return c.render("api_settings", "API and webhooks", p)
}

func (s *Server) apiKeyRevoke(c *Call) error {
	id := c.R.PathValue("kid")
	if !validKeyID(id) {
		return ErrNotFound
	}
	err := c.Tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE pqr.api_key SET revoked_at = now() WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL`, id, c.P.Tenant)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "api_key.revoke", "api_key:"+id, "")
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/settings/api", "Key revoked. It stops working at once.")
}

// apiKeyService makes a personal key the organisation's, so it survives its
// creator leaving: for an integration someone set up with their own key.
func (s *Server) apiKeyService(c *Call) error {
	id := c.R.PathValue("kid")
	if !validKeyID(id) {
		return ErrNotFound
	}
	err := c.Tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE pqr.api_key SET service = true WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL AND NOT service`, id, c.P.Tenant)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "api_key.service", "api_key:"+id, "now the organisation's: survives its creator leaving")
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/settings/api", "The key is now a service key: it keeps working when its creator leaves.")
}

func newSecret() ([]byte, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return b, err
}

func (s *Server) webhookCreate(c *Call) error {
	u := strings.TrimSpace(c.R.PostFormValue("url"))
	if err := webhook.ValidURL(u); err != nil {
		return Bad("The webhook address: %s.", err.Error())
	}
	var events []string
	for _, e := range webhook.Events {
		if c.R.PostFormValue("event_"+strings.ReplaceAll(e, ".", "_")) != "" {
			events = append(events, e)
		}
	}
	if len(events) == 0 {
		return Bad("Choose at least one event.")
	}
	secret, err := newSecret()
	if err != nil {
		return err
	}
	p := apiPage{NewSecret: hex.EncodeToString(secret)}
	err = c.Tx(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`INSERT INTO pqr.webhook (tenant_id, url, events, secret, created_by) VALUES ($1, $2, $3, $4, $5) RETURNING id::text`,
			c.P.Tenant, u, pq.StringArray(events), secret, c.P.User).Scan(&p.NewFor); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "webhook.create", "webhook:"+p.NewFor, u+" ("+strings.Join(events, ", ")+")")
	})
	if err != nil {
		return err
	}
	if err := s.loadAPIPage(c, &p); err != nil {
		return err
	}
	return c.render("api_settings", "API and webhooks", p)
}

func (s *Server) webhookRotate(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return ErrNotFound
	}
	secret, err := newSecret()
	if err != nil {
		return err
	}
	p := apiPage{NewSecret: hex.EncodeToString(secret), NewFor: id}
	err = c.Tx(func(tx *sql.Tx) error {
		var ok bool
		if err := tx.QueryRow(`SELECT coalesce(pqr.webhook_rotate($1, $2), false)`, id, secret).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return ErrNotFound
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "webhook.rotate", "webhook:"+id, fmt.Sprintf("the old secret signs too until %s",
			s.now().Add(24*time.Hour).UTC().Format(time.RFC3339)))
	})
	if err != nil {
		return err
	}
	if err := s.loadAPIPage(c, &p); err != nil {
		return err
	}
	return c.render("api_settings", "API and webhooks", p)
}

func (s *Server) webhookDisable(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return ErrNotFound
	}
	err := c.Tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE pqr.webhook SET disabled_at = now() WHERE id = $1 AND tenant_id = $2 AND disabled_at IS NULL`, id, c.P.Tenant)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "webhook.disable", "webhook:"+id, "")
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/settings/api", "Webhook turned off. Deliveries waiting for it are given up.")
}
