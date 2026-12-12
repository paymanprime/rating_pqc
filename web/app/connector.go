package app

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/connector"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// The risk-platform connector (Stage 5 plan, "Risk-platform connector"):
// the tenant's owners point it at their ServiceNow instance, give it an
// OAuth client, confirm the tables and fields, and decide the vendors it
// could not match. The client secret is sealed here and never shown again.
func (s *Server) connectorRoutes() []Route {
	return []Route{
		{"GET", "/app/settings/connector", OwnerOnly, "connector", s.connectorSettings},
		{"POST", "/app/settings/connector", OwnerOnly, "connector", s.connectorSave},
		{"POST", "/app/settings/connector/sync", OwnerOnly, "connector", s.connectorSyncNow},
		{"POST", "/app/settings/connector/disable", OwnerOnly, "connector", s.connectorDisable},
		{"POST", "/app/settings/connector/vendors/{vid}", OwnerOnly, "connector", s.connectorDecide},
	}
}

func (s *Server) connectorKey() []byte {
	if len(s.ConnectorKey) == 32 {
		return s.ConnectorKey
	}
	return connector.SealKey(s.Cfg.TokenKey)
}

type connectorRow struct {
	ID, Base, ClientID, Source, LastError         string
	Mapping                                       connector.Mapping
	Created                                       time.Time
	Disabled, LastRun, LastOK                     sql.NullTime
	Read, Total, Matched, Review, Parked, Written int
}

type connectorVendor struct {
	ID, Name, Website, State, Supplier, SupplierName, Error string
	MatchedBy                                               string
	Seen                                                    time.Time
}

type supplierChoice struct{ ID, Name string }

type connectorPage struct {
	C         *connectorRow
	Mapping   connector.Mapping
	Fields    []string
	Review    []connectorVendor
	Parked    []connectorVendor
	Decided   []connectorVendor
	Suppliers []supplierChoice
	Running   bool // the global switch (the kill switch)
}

func (s *Server) loadConnector(c *Call, p *connectorPage) error {
	p.Mapping, p.Fields = connector.DefaultMapping(), connector.ScoreFieldNames
	return c.Tx(func(tx *sql.Tx) error {
		var r connectorRow
		var mapping []byte
		err := tx.QueryRow(`SELECT id::text, base_url, client_id, source, mapping, created_at, disabled_at, last_run_at, last_ok_at, last_error,
				vendors_read, vendors_total, matched, review, parked, written
			FROM pqr.connector WHERE tenant_id = $1 AND platform = 'servicenow'`, c.P.Tenant).
			Scan(&r.ID, &r.Base, &r.ClientID, &r.Source, &mapping, &r.Created, &r.Disabled, &r.LastRun, &r.LastOK, &r.LastError,
				&r.Read, &r.Total, &r.Matched, &r.Review, &r.Parked, &r.Written)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			var m connector.Mapping
			_ = json.Unmarshal(mapping, &m)
			r.Mapping = m.Merge()
			p.C, p.Mapping = &r, r.Mapping
			rs, err := tx.Query(`SELECT v.vendor_id, v.name, v.website, v.state, coalesce(v.supplier_id::text, ''), coalesce(s.name, ''), v.error,
					v.matched_by, v.seen_at
				FROM pqr.connector_vendor v LEFT JOIN pqr.supplier s ON s.id = v.supplier_id
				WHERE v.connector_id = $1 AND (v.state IN ('review', 'parked', 'ignored') OR v.matched_by = 'person')
				ORDER BY v.state, v.name, v.vendor_id LIMIT 500`, r.ID)
			if err != nil {
				return err
			}
			for rs.Next() {
				var v connectorVendor
				if err := rs.Scan(&v.ID, &v.Name, &v.Website, &v.State, &v.Supplier, &v.SupplierName, &v.Error, &v.MatchedBy, &v.Seen); err != nil {
					rs.Close()
					return err
				}
				switch {
				case v.State == "review":
					p.Review = append(p.Review, v)
				case v.State == "parked":
					p.Parked = append(p.Parked, v)
				default:
					p.Decided = append(p.Decided, v)
				}
			}
			rs.Close()
		}
		rs, err := tx.Query(`SELECT s.id::text, s.name FROM pqr.tenant_supplier ts JOIN pqr.supplier s ON s.id = ts.supplier_id
			WHERE ts.tenant_id = $1 ORDER BY s.name, s.id`, c.P.Tenant)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var sc supplierChoice
			if err := rs.Scan(&sc.ID, &sc.Name); err != nil {
				return err
			}
			p.Suppliers = append(p.Suppliers, sc)
		}
		if err := rs.Err(); err != nil {
			return err
		}
		var on bool
		err = tx.QueryRow(`SELECT coalesce((SELECT value = 'true'::jsonb FROM public.flag WHERE name = 'connectors'), false)`).Scan(&on)
		p.Running = on
		return err
	})
}

func (s *Server) connectorSettings(c *Call) error {
	var p connectorPage
	if err := s.loadConnector(c, &p); err != nil {
		return err
	}
	return c.render("connector_settings", "Risk-platform connector", p)
}

// connectorSave creates the connector or changes it. A blank secret keeps
// the one held; a new one is sealed to this tenant and connector.
func (s *Server) connectorSave(c *Call) error {
	f := func(k string) string { return strings.TrimSpace(c.R.PostFormValue(k)) }
	base := strings.TrimRight(strings.ToLower(f("base_url")), "/")
	if err := connector.ValidBase(base); err != nil {
		return Bad("The instance address is https:// and a host name, such as https://acme.service-now.com.")
	}
	clientID, secret, source := f("client_id"), c.R.PostFormValue("client_secret"), f("source")
	if clientID == "" || len(clientID) > 200 || strings.ContainsFunc(clientID, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return Bad("The OAuth client ID is required, without spaces.")
	}
	if len(secret) > connector.MaxSecret {
		return Bad("The client secret is too long.")
	}
	if source == "" {
		source = "pqr"
	}
	m := connector.Mapping{VendorTable: f("vendor_table"), VendorQuery: f("vendor_query"), ScoreTable: f("score_table"),
		IssueTable: f("issue_table"), VendorRef: f("vendor_ref"), SourceField: f("source_field"), IssueKeyField: f("issue_key_field"),
		IssueTitleField: f("issue_title_field"), IssueStateField: f("issue_state_field"), IssueOpenValue: f("issue_open_value"),
		IssueClosedValue: f("issue_closed_value"), ScoreFields: map[string]string{}}
	for _, k := range connector.ScoreFieldNames {
		m.ScoreFields[k] = f("score_" + k)
	}
	merged := m.Merge()
	if err := merged.Validate(); err != nil {
		return Bad("%s", strings.TrimPrefix(err.Error(), "connector: "))
	}
	if !validSource(source) {
		return Bad("The source name is letters, digits, dots, dashes and underscores, up to 40.")
	}
	mapping, err := json.Marshal(merged)
	if err != nil {
		return err
	}
	key := s.connectorKey()
	err = c.Tx(func(tx *sql.Tx) error {
		var id string
		err := tx.QueryRow(`SELECT id::text FROM pqr.connector WHERE tenant_id = $1 AND platform = 'servicenow'`, c.P.Tenant).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			if secret == "" {
				return Bad("The client secret is required.")
			}
			id = newUUID()
			sealed, err := connector.Seal(key, c.P.Tenant, id, secret)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO pqr.connector (id, tenant_id, platform, base_url, client_id, secret, mapping, source, created_by)
				VALUES ($1, $2, 'servicenow', $3, $4, $5, $6, $7, $8)`, id, c.P.Tenant, base, clientID, sealed, mapping, source, c.P.User); err != nil {
				return err
			}
			return tenancy.Audit(c.R.Context(), tx, c.P, "connector.create", "connector:"+id, base+" as "+clientID)
		}
		if err != nil {
			return err
		}
		if secret != "" {
			sealed, err := connector.Seal(key, c.P.Tenant, id, secret)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE pqr.connector SET secret = $2 WHERE id = $1`, id, sealed); err != nil {
				return err
			}
		}
		// A new instance or source: what was written is another platform's,
		// so each vendor is written again from scratch.
		if _, err := tx.Exec(`UPDATE pqr.connector_vendor v SET applied_seq = 0, action_keys = '{}' FROM pqr.connector c
			WHERE c.id = $1 AND v.connector_id = c.id AND (c.base_url <> $2 OR c.source <> $3)`, id, base, source); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE pqr.connector SET base_url = $2, client_id = $3, mapping = $4, source = $5, updated_at = now() WHERE id = $1`,
			id, base, clientID, mapping, source); err != nil {
			return err
		}
		detail := base + " as " + clientID
		if secret != "" {
			detail += "; new client secret"
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "connector.change", "connector:"+id, detail)
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/settings/connector", "Saved. The next pass runs within the hour, or now if you ask.")
}

func validSource(s string) bool {
	if len(s) == 0 || len(s) > 40 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (s *Server) connectorSyncNow(c *Call) error {
	err := c.Tx(func(tx *sql.Tx) error {
		var id string
		err := tx.QueryRow(`SELECT id::text FROM pqr.connector WHERE tenant_id = $1 AND platform = 'servicenow' AND disabled_at IS NULL`, c.P.Tenant).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return Bad("Set the connector up, or turn it on, first.")
		}
		if err != nil {
			return err
		}
		return connector.Enqueue(c.R.Context(), tx, id, c.P.Tenant, s.now())
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/settings/connector", "A pass is queued; this page shows its outcome when it ends.")
}

// connectorDisable turns the connector off, or on again.
func (s *Server) connectorDisable(c *Call) error {
	on := c.R.PostFormValue("on") == "1"
	err := c.Tx(func(tx *sql.Tx) error {
		var id string
		err := tx.QueryRow(`UPDATE pqr.connector SET disabled_at = CASE WHEN $2 THEN NULL ELSE now() END, updated_at = now()
			WHERE tenant_id = $1 AND platform = 'servicenow' RETURNING id::text`, c.P.Tenant, on).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		action := "connector.disable"
		if on {
			action = "connector.enable"
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, action, "connector:"+id, "")
	})
	if err != nil {
		return err
	}
	if on {
		return c.redirect("/app/settings/connector", "Turned on.")
	}
	return c.redirect("/app/settings/connector", "Turned off. Nothing more is written to your instance; what was written stays there.")
}

// connectorDecide records a person's decision about one vendor: a supplier
// on the tenant's list, ignore it, or clear a parked one so the next pass
// tries again.
func (s *Server) connectorDecide(c *Call) error {
	vid := c.R.PathValue("vid")
	if len(vid) == 0 || len(vid) > 64 || strings.ContainsFunc(vid, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	}) {
		return ErrNotFound
	}
	choice := c.R.PostFormValue("supplier")
	err := c.Tx(func(tx *sql.Tx) error {
		var cid, state, sup string
		err := tx.QueryRow(`SELECT c.id::text, v.state, coalesce(v.supplier_id::text, '') FROM pqr.connector c
			JOIN pqr.connector_vendor v ON v.connector_id = c.id WHERE c.tenant_id = $1 AND c.platform = 'servicenow' AND v.vendor_id = $2`,
			c.P.Tenant, vid).Scan(&cid, &state, &sup)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var res sql.Result
		switch {
		case choice == "retry" && state == "parked":
			res, err = tx.Exec(`UPDATE pqr.connector_vendor SET state = 'matched', error = '', updated_at = now() WHERE connector_id = $1 AND vendor_id = $2`, cid, vid)
		case choice == "ignore":
			res, err = tx.Exec(`UPDATE pqr.connector_vendor SET state = 'ignored', supplier_id = NULL, matched_by = 'person', updated_at = now()
				WHERE connector_id = $1 AND vendor_id = $2`, cid, vid)
		case choice == "review":
			res, err = tx.Exec(`UPDATE pqr.connector_vendor SET state = 'review', supplier_id = NULL, matched_by = '', updated_at = now()
				WHERE connector_id = $1 AND vendor_id = $2`, cid, vid)
		case uuidLike(choice):
			var ok bool
			if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM pqr.tenant_supplier WHERE tenant_id = $1 AND supplier_id = $2)`, c.P.Tenant, choice).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return Bad("Choose a supplier on your list.")
			}
			res, err = tx.Exec(`UPDATE pqr.connector_vendor SET state = 'matched', supplier_id = $3, matched_by = 'person', error = '',
					applied_seq = CASE WHEN supplier_id = $3 THEN applied_seq ELSE 0 END, updated_at = now()
				WHERE connector_id = $1 AND vendor_id = $2`, cid, vid, choice)
		default:
			return Bad("Choose a supplier, or ignore the vendor.")
		}
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "connector.vendor", "connector:"+cid, vid+": "+choice)
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/settings/connector", "Recorded. The next pass writes it.")
}
