package app

import (
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/discovery/normalise"
	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/tenancy"
	"github.com/paymanprime/rating_pqc/verify/e4"
)

func (s *Server) buyerRoutes() []Route {
	return []Route{
		{"GET", "/app/suppliers", BuyerRead, "", s.suppliers},
		{"GET", "/app/suppliers/template.csv", BuyerRead, "", s.importTemplate},
		{"POST", "/app/suppliers/import", BuyerWrite, "import", s.importSuppliers},
		{"GET", "/app/suppliers/{id}", BuyerRead, "", s.supplierFile},
		{"POST", "/app/suppliers/{id}", BuyerWrite, "", s.supplierUpdate},
		{"POST", "/app/suppliers/{id}/remove", BuyerWrite, "", s.supplierRemove},
		{"POST", "/app/suppliers/{id}/endpoints", BuyerWrite, "", s.endpointDeclare},
		{"POST", "/app/endpoints/{id}/exclude", BuyerWrite, "", s.endpointExclude},
		{"POST", "/app/endpoints/{id}/include", BuyerWrite, "", s.endpointInclude},
		{"POST", "/app/endpoints/{id}/remove", BuyerWrite, "", s.endpointRemove},
		{"POST", "/app/endpoints/{id}/flow", BuyerWrite, "", s.endpointFlow},
		{"POST", "/app/endpoints/{id}/role", BuyerWrite, "method10", s.endpointRole},
		{"GET", "/app/artefacts/{id}/pages/{n}", BuyerRead, "", s.artefactPage},
		{"GET", "/app/campaigns", BuyerRead, "campaigns", s.campaigns},
		{"POST", "/app/campaigns", BuyerWrite, "campaigns", s.campaignCreate},
		{"POST", "/app/campaigns/{id}/cancel", BuyerWrite, "campaigns", s.campaignCancel},
		{"GET", "/app/users", BuyerRead, "", s.users},
		{"POST", "/app/users", OwnerOnly, "", s.userInvite},
		{"POST", "/app/users/{id}", OwnerOnly, "", s.userUpdate},
		{"GET", "/app/settings", BuyerRead, "", s.settings},
		{"POST", "/app/settings", OwnerOnly, "", s.settingsUpdate},
		{"GET", "/app/audit.csv", OwnerOnly, "", s.auditExport},
	}
}

// ---------------------------------------------------------------- suppliers

type supplierRow struct {
	ID, Name, Domain, Label, Kind string
	Tier, Endpoints               int
	LastCampaign                  sql.NullTime
	Rated                         bool
	Band, Class                   string
	Score, Lo, Hi, Coverage       float64
}

func (s *Server) suppliers(c *Call) error {
	var rows []supplierRow
	err := c.Tx(func(tx *sql.Tx) error {
		rs, err := tx.Query(`SELECT s.id::text, s.name, s.domain, ts.label, ts.service_kind, ts.tier,
			(SELECT count(*) FROM pqr.endpoint e WHERE e.supplier_id = s.id AND e.removed_at IS NULL),
			(SELECT max(sent_at) FROM pqr.campaign c WHERE c.supplier_id = s.id AND c.tenant_id = ts.tenant_id),
			r.band, r.triage_class, r.score, r.lo, r.hi, r.coverage
			FROM pqr.tenant_supplier ts JOIN pqr.supplier s ON s.id = ts.supplier_id
			LEFT JOIN LATERAL (SELECT band, triage_class, score::float8, lo::float8, hi::float8, coverage::float8 FROM pqr.rating r
			  WHERE r.tenant_id = ts.tenant_id AND r.supplier_id = s.id ORDER BY computed_at DESC LIMIT 1) r ON true
			WHERE ts.tenant_id = $1 ORDER BY ts.tier, s.name`, c.P.Tenant)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var r supplierRow
			var band, class sql.NullString
			var sc, lo, hi, cov sql.NullFloat64
			if err := rs.Scan(&r.ID, &r.Name, &r.Domain, &r.Label, &r.Kind, &r.Tier, &r.Endpoints, &r.LastCampaign, &band, &class, &sc, &lo, &hi, &cov); err != nil {
				return err
			}
			r.Rated, r.Band, r.Class, r.Score, r.Lo, r.Hi, r.Coverage = band.Valid, band.String, class.String, sc.Float64, lo.Float64, hi.Float64, cov.Float64
			rows = append(rows, r)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	return c.render("suppliers", "Suppliers", rows)
}

func (s *Server) importTemplate(c *Call) error {
	c.W.Header().Set("Content-Type", "text/csv; charset=utf-8")
	c.W.Header().Set("Content-Disposition", `attachment; filename="suppliers.csv"`)
	_, err := io.WriteString(c.W, evidence.TemplateCSV)
	return err
}

// KindDiscoverSupplier is the worker's discovery for a newly imported
// supplier (evidence.Deps handles it).
const KindDiscoverSupplier = evidence.KindDiscoverSupplier

type importResult struct {
	Rows     []evidence.Row
	Problems []evidence.Problem
	New      int
}

func (s *Server) importSuppliers(c *Call) error {
	f, _, err := c.R.FormFile("file")
	if err != nil {
		return Bad("Choose a CSV file to import.")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, evidence.MaxImportBytes+1))
	if err != nil {
		return err
	}
	rows, problems, err := evidence.ParseImport(data, normalise.PSL)
	if err != nil {
		return Bad("%s", err.Error())
	}
	res := importResult{Rows: rows, Problems: problems}
	err = c.Tx(func(tx *sql.Tx) error {
		for _, r := range rows {
			var sid string
			if err := tx.QueryRow(`SELECT pqr.supplier_ensure($1, $2)::text`, r.Domain, r.Name).Scan(&sid); err != nil {
				return err
			}
			var inserted bool
			if err := tx.QueryRow(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier, label, service_kind) VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (tenant_id, supplier_id) DO UPDATE SET tier = EXCLUDED.tier, label = EXCLUDED.label, service_kind = EXCLUDED.service_kind
				RETURNING xmax = 0`, c.P.Tenant, sid, r.Tier, r.Name, r.Kind).Scan(&inserted); err != nil {
				return err
			}
			if inserted {
				res.New++
			}
			for _, d := range r.Declared {
				if _, err := tx.Exec(`INSERT INTO pqr.endpoint (supplier_id, tenant_id, host, port, protocol, role, source, attribution)
					VALUES ($1, $2, $3, $4, $5, $6, 'buyer', 'declared') ON CONFLICT DO NOTHING`,
					sid, c.P.Tenant, d.Host, d.Port, d.Protocol, d.Role); err != nil {
					return err
				}
			}
			if _, err := jobq.Insert(c.R.Context(), tx, KindDiscoverSupplier, c.P.Tenant+":"+sid+":"+s.now().UTC().Format("2006-01-02"),
				evidence.DiscoverArgs{Tenant: c.P.Tenant, Supplier: sid}, time.Time{}); err != nil {
				return err
			}
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "suppliers.import", fmt.Sprintf("%d suppliers", len(rows)),
			fmt.Sprintf("%d new, %d refused lines", res.New, len(problems)))
	})
	if err != nil {
		return err
	}
	return c.render("import_result", "Import", res)
}

// ---------------------------------------------------------------- the supplier file

type endpointRow struct {
	ID, Host, Protocol, Role, Source, Attribution string
	Port                                          int
	Declared, Edge, Excluded                      bool
	ConfirmedRole                                 string // this buyer's confirmation of a discovered endpoint's role (method 1.0)
	ExcludeReason                                 string
	FlowYears                                     sql.NullFloat64
	Class, Majority, Worst                        string
	ObservedAt                                    sql.NullTime
}

type itemRow struct {
	ID, Topic, Answer, Status string
	Dim                       int
	Asked                     bool
	NA                        string
	Grade                     int
	Rubric                    sql.NullFloat64
	Graded                    sql.NullTime
	Dated                     sql.NullTime
	Contradicted              bool
}

type ratingRow struct {
	At                      time.Time
	Score, Lo, Hi, Coverage float64
	Band, Class, Reason     string
	Profile, Method         string
	Observed, Attested      sql.NullFloat64 // method 1.0's split display
}

type artefactRow struct {
	ID, Filename, State string
	Pages               int
}

type supplierFile struct {
	ID, Name, Domain, Label, Kind string
	Tier                          int
	RequiredBy                    sql.NullTime
	Endpoints                     []endpointRow
	Items                         []itemRow
	Ratings                       []ratingRow
	Artefacts                     []artefactRow
	Findings                      []score.Finding
	Released                      bool
	// Stage 4 (R2a, the tenant's "evidence" flag): verified evidence,
	// disputes and corrections, and the signed-handshake challenge form.
	Stage4        bool
	Handshake     bool
	Exports       bool // contract clauses
	Verifications []verificationRow
	Challenges    []challengeRow
	Evidence      []evidenceRow
	Disputes      []disputeRow
	E4Label       string
	Method10      bool // the tenant rates by method 1.0
}

func (s *Server) supplierFile(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return ErrNotFound
	}
	f := supplierFile{ID: id}
	err := c.Tx(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT s.name, s.domain, ts.label, ts.service_kind, ts.tier, ts.required_by FROM pqr.tenant_supplier ts
			JOIN pqr.supplier s ON s.id = ts.supplier_id WHERE ts.tenant_id = $1 AND ts.supplier_id = $2`, c.P.Tenant, id).
			Scan(&f.Name, &f.Domain, &f.Label, &f.Kind, &f.Tier, &f.RequiredBy); err != nil {
			return err
		}
		eps, err := loadEndpoints(tx, c.P.Tenant, id)
		if err != nil {
			return err
		}
		f.Endpoints = eps
		if f.Method10, err = s.flag(c, "method10"); err != nil {
			return err
		}
		answers := map[string]itemRow{}
		rs, err := tx.Query(`SELECT a.question_id, a.body, a.status, a.not_applicable, a.na_reason, a.dated_at,
			g.grade, g.rubric, g.graded_at,
			EXISTS (SELECT 1 FROM pqr.contradiction x WHERE x.answer_id = a.id AND x.resolved_at IS NULL)
			FROM pqr.answer a LEFT JOIN LATERAL (SELECT grade, rubric::float8, graded_at FROM pqr.grade_queue q
			  WHERE q.answer_id = a.id AND q.state = 'graded' ORDER BY graded_at DESC LIMIT 1) g ON true
			WHERE a.supplier_id = $1`, id)
		if err != nil {
			return err
		}
		for rs.Next() {
			var it itemRow
			var na bool
			var grade sql.NullInt64
			if err := rs.Scan(&it.ID, &it.Answer, &it.Status, &na, &it.NA, &it.Dated, &grade, &it.Rubric, &it.Graded, &it.Contradicted); err != nil {
				rs.Close()
				return err
			}
			it.Grade = -1
			if grade.Valid {
				it.Grade = int(grade.Int64)
			}
			if na && it.NA == "" {
				it.NA = "not applicable, as the supplier says"
			}
			answers[it.ID] = it
			f.Released = true
		}
		rs.Close()
		for _, q := range s.Bank.Items {
			it, ok := answers[q.ID]
			if !ok {
				it = itemRow{ID: q.ID, Grade: -1}
			}
			it.Topic, it.Dim = q.Topic, q.Dim
			asked, why := s.Bank.AskedFor(q.ID, f.Tier, f.Kind)
			it.Asked = asked
			if !asked {
				it.NA = why
			}
			f.Items = append(f.Items, it)
		}
		rs, err = tx.Query(`SELECT computed_at, score::float8, lo::float8, hi::float8, coverage::float8, band, triage_class, triage_reason, profile, method, findings,
			observed_part, attested_part
			FROM pqr.rating WHERE tenant_id = $1 AND supplier_id = $2 ORDER BY computed_at DESC LIMIT 30`, c.P.Tenant, id)
		if err != nil {
			return err
		}
		for rs.Next() {
			var r ratingRow
			var findings []byte
			if err := rs.Scan(&r.At, &r.Score, &r.Lo, &r.Hi, &r.Coverage, &r.Band, &r.Class, &r.Reason, &r.Profile, &r.Method, &findings,
				&r.Observed, &r.Attested); err != nil {
				rs.Close()
				return err
			}
			if len(f.Ratings) == 0 {
				f.Findings = decodeFindings(findings)
			}
			f.Ratings = append(f.Ratings, r)
		}
		rs.Close()
		rs, err = tx.Query(`SELECT id::text, filename, state, coalesce(pages, 0) FROM pqr.artefact WHERE supplier_id = $1 ORDER BY created_at`, id)
		if err != nil {
			return err
		}
		for rs.Next() {
			var a artefactRow
			if err := rs.Scan(&a.ID, &a.Filename, &a.State, &a.Pages); err != nil {
				rs.Close()
				return err
			}
			f.Artefacts = append(f.Artefacts, a)
		}
		rs.Close()
		if err := rs.Err(); err != nil {
			return err
		}
		if f.Exports, err = s.flag(c, "exports"); err != nil {
			return err
		}
		if f.Stage4, err = s.flag(c, "evidence"); err != nil || !f.Stage4 {
			return err
		}
		if f.Handshake, err = s.flag(c, "handshake"); err != nil {
			return err
		}
		if f.Verifications, err = loadVerifications(tx, id); err != nil {
			return err
		}
		if f.Challenges, f.Evidence, err = s.loadEvidence(tx, id, c.P.Tenant); err != nil {
			return err
		}
		f.E4Label = e4.Label
		f.Disputes, err = queryDisputes(tx, s.now(), `d.supplier_id = $1`, id)
		return err
	})
	if err != nil {
		return err
	}
	return c.render("supplier", f.Name, f)
}

// loadEndpoints returns the endpoints the caller sees for a supplier, with
// their latest confirmed (majority) and worst observations.
func loadEndpoints(tx *sql.Tx, tenant, supplier string) ([]endpointRow, error) {
	rs, err := tx.Query(`SELECT e.id::text, e.host, e.port, e.protocol, e.role, e.source, e.attribution, e.tenant_id IS NOT NULL, e.edge,
		x.reason, df.x_years::float8, coalesce(st.class, ''), coalesce(st.majority->>'summary', ''), coalesce(st.worst->>'summary', ''), st.observed_at,
		coalesce(er.role, '')
		FROM pqr.endpoint e
		LEFT JOIN pqr.endpoint_exclusion x ON x.endpoint_id = e.id AND x.tenant_id = $1
		LEFT JOIN pqr.endpoint_role er ON er.endpoint_id = e.id AND er.tenant_id = $1
		LEFT JOIN pqr.data_flow df ON df.endpoint_id = e.id AND df.tenant_id = $1
		LEFT JOIN pqr.target t ON t.host = e.host AND t.port = e.port AND t.protocol = e.protocol
		LEFT JOIN pqr.observation_state st ON st.target_id = t.id
		WHERE e.supplier_id = $2 AND e.removed_at IS NULL ORDER BY e.tenant_id IS NULL, e.host, e.port`, nullable(tenant), supplier)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []endpointRow
	for rs.Next() {
		var e endpointRow
		var reason sql.NullString
		if err := rs.Scan(&e.ID, &e.Host, &e.Port, &e.Protocol, &e.Role, &e.Source, &e.Attribution, &e.Declared, &e.Edge,
			&reason, &e.FlowYears, &e.Class, &e.Majority, &e.Worst, &e.ObservedAt, &e.ConfirmedRole); err != nil {
			return nil, err
		}
		e.Excluded, e.ExcludeReason = reason.Valid, reason.String
		out = append(out, e)
	}
	return out, rs.Err()
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (s *Server) supplierUpdate(c *Call) error {
	id := c.R.PathValue("id")
	tier, err := strconv.Atoi(c.R.PostFormValue("tier"))
	if err != nil || tier < 1 || tier > 4 {
		return Bad("Tier must be 1 (critical) to 4.")
	}
	kind := c.R.PostFormValue("service")
	if !contains(evidence.ServiceKinds, kind) {
		return Bad("Choose software, hardware or mixed.")
	}
	var req any
	if v := c.R.PostFormValue("required_by"); v != "" {
		d, err := time.Parse("2006-01-02", v)
		if err != nil {
			return Bad("The required date should look like 2029-06-30.")
		}
		req = d
	}
	label := strings.TrimSpace(c.R.PostFormValue("label"))
	if len(label) > 200 {
		return Bad("The name is too long.")
	}
	err = c.Tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE pqr.tenant_supplier SET tier = $3, service_kind = $4, required_by = $5, label = $6
			WHERE tenant_id = $1 AND supplier_id = $2`, c.P.Tenant, id, tier, kind, req, label)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "supplier.update", "supplier:"+id, fmt.Sprintf("tier %d, %s", tier, kind))
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/suppliers/"+id, "Saved.")
}

func (s *Server) supplierRemove(c *Call) error {
	id := c.R.PathValue("id")
	err := c.Tx(func(tx *sql.Tx) error {
		var live int
		if err := tx.QueryRow(`SELECT count(*) FROM pqr.campaign WHERE tenant_id = $1 AND supplier_id = $2 AND cancelled_at IS NULL`, c.P.Tenant, id).Scan(&live); err != nil {
			return err
		}
		if live > 0 {
			return Bad("This supplier has campaigns, so it stays on your list. Set it to tier 4 to ask it the least.")
		}
		if _, err := tx.Exec(`UPDATE pqr.endpoint SET removed_at = now() WHERE tenant_id = $1 AND supplier_id = $2 AND removed_at IS NULL`, c.P.Tenant, id); err != nil {
			return err
		}
		res, err := tx.Exec(`DELETE FROM pqr.tenant_supplier WHERE tenant_id = $1 AND supplier_id = $2`, c.P.Tenant, id)
		if err != nil {
			var pe *pq.Error
			if errors.As(err, &pe) && pe.Code == "23503" {
				return Bad("This supplier has campaigns or ratings, so it stays on your list. Set it to tier 4 to ask it the least.")
			}
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "supplier.remove", "supplier:"+id, "")
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/suppliers", "Removed from your list.")
}

func (s *Server) endpointDeclare(c *Call) error {
	id := c.R.PathValue("id")
	rows, problems, err := evidence.ParseImport([]byte("domain,tier,endpoints\nplaceholder.com,4,"+strings.ReplaceAll(c.R.PostFormValue("endpoint"), ",", " ")+"\n"), normalise.PSL)
	if err != nil || len(problems) > 0 || len(rows) != 1 || len(rows[0].Declared) == 0 {
		why := "Give the endpoint as host, host:port or host:port/protocol."
		if len(problems) > 0 {
			why = problems[0].Reason
		}
		return Bad("%s", why)
	}
	err = c.Tx(func(tx *sql.Tx) error {
		for _, d := range rows[0].Declared {
			if _, err := tx.Exec(`INSERT INTO pqr.endpoint (supplier_id, tenant_id, host, port, protocol, role, source, attribution)
				VALUES ($1, $2, $3, $4, $5, $6, 'buyer', 'declared') ON CONFLICT DO NOTHING`, id, c.P.Tenant, d.Host, d.Port, d.Protocol, d.Role); err != nil {
				var pe *pq.Error
				if errors.As(err, &pe) && (pe.Code == "42501" || pe.Code == "23503") {
					return ErrNotFound
				}
				return err
			}
			if err := tenancy.Audit(c.R.Context(), tx, c.P, "endpoint.declare", "supplier:"+id, fmt.Sprintf("%s:%d/%s", d.Host, d.Port, d.Protocol)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/suppliers/"+id, "Endpoint declared. It is measured from the next daily run.")
}

// endpointSupplier returns the supplier of an endpoint the caller can see.
func endpointSupplier(tx *sql.Tx, id string) (string, bool, error) {
	if !uuidLike(id) {
		return "", false, ErrNotFound
	}
	var sup string
	var declared bool
	err := tx.QueryRow(`SELECT supplier_id::text, tenant_id IS NOT NULL FROM pqr.endpoint WHERE id = $1`, id).Scan(&sup, &declared)
	return sup, declared, err
}

func (s *Server) endpointExclude(c *Call) error {
	id, reason := c.R.PathValue("id"), strings.TrimSpace(c.R.PostFormValue("reason"))
	if reason == "" || len(reason) > 500 {
		return Bad("Give a reason: it is recorded and shown with the rating.")
	}
	var sup string
	err := c.Tx(func(tx *sql.Tx) error {
		var err error
		if sup, _, err = endpointSupplier(tx, id); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO pqr.endpoint_exclusion (tenant_id, endpoint_id, reason, excluded_by) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id, endpoint_id) DO UPDATE SET reason = EXCLUDED.reason`, c.P.Tenant, id, reason, c.P.User); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "endpoint.exclude", "endpoint:"+id, reason)
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/suppliers/"+sup, "Excluded from the rating.")
}

// endpointRole records the buyer's confirmation of a discovered endpoint's
// role. Under method 1.0 an unconfirmed discovered endpoint weighs at most
// 0.3, whatever role discovery guessed.
func (s *Server) endpointRole(c *Call) error {
	id, role := c.R.PathValue("id"), c.R.PostFormValue("role")
	switch role {
	case "data", "auth", "portal", "admin", "mail", "marketing":
	default:
		return Bad("Choose a role.")
	}
	var sup string
	err := c.Tx(func(tx *sql.Tx) error {
		var declared bool
		var err error
		if sup, declared, err = endpointSupplier(tx, id); err != nil {
			return err
		}
		if declared {
			return Bad("You declared this endpoint: its role is yours already.")
		}
		if _, err := tx.Exec(`INSERT INTO pqr.endpoint_role (tenant_id, endpoint_id, role, confirmed_by) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id, endpoint_id) DO UPDATE SET role = EXCLUDED.role, confirmed_by = EXCLUDED.confirmed_by, confirmed_at = now()`,
			c.P.Tenant, id, role, c.P.User); err != nil {
			return err
		}
		if _, err := jobq.Insert(c.R.Context(), tx, KindRescoreSupplier, sup+":role:"+id+":"+role, map[string]string{"supplier": sup}, time.Time{}); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "endpoint.role", "endpoint:"+id, role)
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/suppliers/"+sup, "Role confirmed: the rating is being recomputed.")
}

func (s *Server) endpointInclude(c *Call) error {
	id := c.R.PathValue("id")
	var sup string
	err := c.Tx(func(tx *sql.Tx) error {
		var err error
		if sup, _, err = endpointSupplier(tx, id); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM pqr.endpoint_exclusion WHERE tenant_id = $1 AND endpoint_id = $2`, c.P.Tenant, id); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "endpoint.include", "endpoint:"+id, "")
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/suppliers/"+sup, "Included again.")
}

func (s *Server) endpointRemove(c *Call) error {
	id := c.R.PathValue("id")
	var sup string
	err := c.Tx(func(tx *sql.Tx) error {
		var declared bool
		var err error
		if sup, declared, err = endpointSupplier(tx, id); err != nil {
			return err
		}
		if !declared {
			return Bad("A discovered endpoint cannot be removed; exclude it, with a reason.")
		}
		if _, err := tx.Exec(`UPDATE pqr.endpoint SET removed_at = now() WHERE id = $1 AND tenant_id = $2`, id, c.P.Tenant); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "endpoint.remove", "endpoint:"+id, "")
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/suppliers/"+sup, "Removed.")
}

// endpointFlow records a data flow (years the data must stay confidential,
// for triage T1); an empty value removes it.
func (s *Server) endpointFlow(c *Call) error {
	id, v := c.R.PathValue("id"), strings.TrimSpace(c.R.PostFormValue("years"))
	var sup string
	err := c.Tx(func(tx *sql.Tx) error {
		var err error
		if sup, _, err = endpointSupplier(tx, id); err != nil {
			return err
		}
		if v == "" {
			_, err = tx.Exec(`DELETE FROM pqr.data_flow WHERE tenant_id = $1 AND endpoint_id = $2`, c.P.Tenant, id)
		} else {
			x, perr := strconv.ParseFloat(v, 64)
			if perr != nil || x < 0 || x > 100 {
				return Bad("Years must be a number from 0 to 100.")
			}
			_, err = tx.Exec(`INSERT INTO pqr.data_flow VALUES ($1, $2, $3) ON CONFLICT (tenant_id, endpoint_id) DO UPDATE SET x_years = EXCLUDED.x_years`, c.P.Tenant, id, x)
		}
		if err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "endpoint.flow", "endpoint:"+id, v)
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/suppliers/"+sup, "Saved.")
}

// artefactPage serves one converted page image of an artefact the supplier
// released to this buyer. The original upload is never served.
func (s *Server) artefactPage(c *Call) error {
	id := c.R.PathValue("id")
	n, err := strconv.Atoi(c.R.PathValue("n"))
	if err != nil || n < 1 || !uuidLike(id) {
		return ErrNotFound
	}
	var pages int
	if err := c.Tx(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT coalesce(pages, 0) FROM pqr.artefact WHERE id = $1 AND state = 'converted'`, id).Scan(&pages)
	}); err != nil {
		return err
	}
	if n > pages || s.Pages == nil {
		return ErrNotFound
	}
	return servePage(c, s.Pages, id, n)
}

func servePage(c *Call, p Pages, artefact string, n int) error {
	b, err := p.Get(c.R.Context(), evidence.PageKey(artefact, n))
	if err != nil {
		return err
	}
	c.W.Header().Set("Content-Type", "image/png")
	c.W.Header().Set("Content-Security-Policy", "default-src 'none'")
	c.W.Header().Set("Cache-Control", "private, no-store")
	_, err = c.W.Write(b)
	return err
}

// ---------------------------------------------------------------- campaigns

type campaignRow struct {
	ID, Supplier, Email, State string
	Tier, Items                int
	SendAt, Due                time.Time
	Sent, Submitted            sql.NullTime
}

type campaignsPage struct {
	Campaigns []campaignRow
	Suppliers []supplierRow
	Today     string
	Zones     []string
}

// TimeZones offered for a recipient; any IANA name is accepted.
var TimeZones = []string{"America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "Europe/London",
	"Europe/Berlin", "Europe/Paris", "Asia/Kolkata", "Asia/Singapore", "Asia/Tokyo", "Australia/Sydney", "UTC"}

func (s *Server) campaigns(c *Call) error {
	p := campaignsPage{Today: s.now().Format("2006-01-02"), Zones: TimeZones}
	err := c.Tx(func(tx *sql.Tx) error {
		rs, err := tx.Query(`SELECT c.id::text, s.name, c.contact_email, c.tier, c.send_at, c.due_at, c.sent_at, c.submitted_at,
			CASE WHEN c.cancelled_at IS NOT NULL THEN 'cancelled' WHEN c.bounced_at IS NOT NULL THEN 'bounced'
			     WHEN c.submitted_at IS NOT NULL THEN 'answered' WHEN c.sent_at IS NOT NULL THEN 'sent' ELSE 'scheduled' END,
			(SELECT count(*) FROM pqr.campaign_item i WHERE i.campaign_id = c.id)
			FROM pqr.campaign c JOIN pqr.supplier s ON s.id = c.supplier_id WHERE c.tenant_id = $1 ORDER BY c.created_at DESC`, c.P.Tenant)
		if err != nil {
			return err
		}
		for rs.Next() {
			var r campaignRow
			if err := rs.Scan(&r.ID, &r.Supplier, &r.Email, &r.Tier, &r.SendAt, &r.Due, &r.Sent, &r.Submitted, &r.State, &r.Items); err != nil {
				rs.Close()
				return err
			}
			p.Campaigns = append(p.Campaigns, r)
		}
		rs.Close()
		rs, err = tx.Query(`SELECT s.id::text, s.name, ts.tier FROM pqr.tenant_supplier ts JOIN pqr.supplier s ON s.id = ts.supplier_id
			WHERE ts.tenant_id = $1 ORDER BY s.name`, c.P.Tenant)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var r supplierRow
			if err := rs.Scan(&r.ID, &r.Name, &r.Tier); err != nil {
				return err
			}
			p.Suppliers = append(p.Suppliers, r)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	return c.render("campaigns", "Campaigns", p)
}

// SendTime is 09:00 on day in the recipient's time zone (Stage 3 plan,
// "January's dates").
func SendTime(day, zone string) (time.Time, error) {
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return time.Time{}, fmt.Errorf("unknown time zone %q", zone)
	}
	d, err := time.ParseInLocation("2006-01-02", day, loc)
	if err != nil {
		return time.Time{}, errors.New("the date should look like 2027-01-19")
	}
	// 09:00 on the wall clock, also on a day the clocks change.
	return time.Date(d.Year(), d.Month(), d.Day(), 9, 0, 0, 0, loc), nil
}

func (s *Server) campaignCreate(c *Call) error {
	sup := c.R.PostFormValue("supplier")
	email := strings.ToLower(strings.TrimSpace(c.R.PostFormValue("email")))
	if !uuidLike(sup) {
		return Bad("Choose a supplier.")
	}
	if len(email) > 254 || !strings.Contains(email, "@") || strings.ContainsAny(email, " \r\n<>,;") {
		return Bad("Give the supplier contact's email address.")
	}
	sendAt, err := SendTime(c.R.PostFormValue("date"), c.R.PostFormValue("zone"))
	if err != nil {
		return Bad("%s", err.Error())
	}
	if sendAt.Before(s.now().Add(-time.Minute)) {
		return Bad("09:00 on that day has passed in the recipient's time zone. Choose a later day.")
	}
	var id string
	err = c.Tx(func(tx *sql.Tx) error {
		var tier int
		var kind, from string
		if err := tx.QueryRow(`SELECT ts.tier, ts.service_kind, coalesce(NULLIF(t.campaign_from, ''), t.name) FROM pqr.tenant_supplier ts
			JOIN pqr.tenant t ON t.id = ts.tenant_id WHERE ts.tenant_id = $1 AND ts.supplier_id = $2`, c.P.Tenant, sup).Scan(&tier, &kind, &from); err != nil {
			return err
		}
		var contact string
		if err := tx.QueryRow(`SELECT pqr.supplier_contact_ensure($1, $2)::text`, sup, email).Scan(&contact); err != nil {
			return err
		}
		if err := tx.QueryRow(`INSERT INTO pqr.campaign (tenant_id, supplier_id, tier, from_name, contact_email, contact_user, time_zone, send_at, due_at, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id::text`,
			c.P.Tenant, sup, tier, from, email, contact, c.R.PostFormValue("zone"), sendAt, sendAt.Add(30*24*time.Hour), c.P.User).Scan(&id); err != nil {
			return err
		}
		for _, q := range s.Bank.Asked(tier, kind) {
			if _, err := tx.Exec(`INSERT INTO pqr.campaign_item VALUES ($1, $2, $3, $4)`, id, c.P.Tenant, sup, q.ID); err != nil {
				return err
			}
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "campaign.create", "campaign:"+id, fmt.Sprintf("to %s, tier %d, sends %s", email, tier, sendAt.UTC().Format(time.RFC3339)))
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/campaigns", "Scheduled for 09:00 on "+c.R.PostFormValue("date")+" in the recipient's time zone.")
}

func (s *Server) campaignCancel(c *Call) error {
	id := c.R.PathValue("id")
	err := c.Tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE pqr.campaign SET cancelled_at = now() WHERE id = $1 AND tenant_id = $2 AND cancelled_at IS NULL AND submitted_at IS NULL`, id, c.P.Tenant)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "campaign.cancel", "campaign:"+id, "")
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/campaigns", "Cancelled. No further mail goes out for it.")
}

// ---------------------------------------------------------------- users

type userRow struct {
	ID, Email, Name, Role string
	LastSignin            sql.NullTime
	Removed               bool
}

func (s *Server) users(c *Call) error {
	var us []userRow
	err := c.Tx(func(tx *sql.Tx) error {
		rs, err := tx.Query(`SELECT id::text, email, name, role, last_signin, removed_at IS NOT NULL FROM pqr.app_user WHERE tenant_id = $1 ORDER BY removed_at IS NOT NULL, email`, c.P.Tenant)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var u userRow
			if err := rs.Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.LastSignin, &u.Removed); err != nil {
				return err
			}
			us = append(us, u)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	return c.render("users", "Users", us)
}

func validRole(r string) bool { return r == "owner" || r == "analyst" || r == "viewer" }

// userInvite adds a user and emails them. The invitation does not carry a
// sign-in link, which is bound to the browser that asks for it: it sends the
// invitee to the sign-in page for their own address.
func (s *Server) userInvite(c *Call) error {
	email := strings.ToLower(strings.TrimSpace(c.R.PostFormValue("email")))
	role := c.R.PostFormValue("role")
	if len(email) > 254 || !strings.Contains(email, "@") || strings.ContainsAny(email, " \r\n<>,;") || !validRole(role) {
		return Bad("Give an email address and a role.")
	}
	err := c.Tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO pqr.app_user (email, name, tenant_id, role, invited_by) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, email) WHERE tenant_id IS NOT NULL DO UPDATE SET role = EXCLUDED.role, removed_at = NULL`,
			email, strings.TrimSpace(c.R.PostFormValue("name")), c.P.Tenant, role, c.P.User); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "user.invite", "user:"+email, role)
	})
	if err != nil {
		return err
	}
	_, err = s.Mail.Send(c.R.Context(), email, report.Email{
		Subject: c.Org + " invited you to its post-quantum supplier ratings",
		Text: fmt.Sprintf(`%s added you to %s as %s.

Sign in with this address at %s/app/signin; we will email you a link.
`, c.Email, c.Org, roleName(role), s.Cfg.BaseURL),
	}, map[string]string{"kind": "invitation"})
	if err != nil {
		return err
	}
	return c.redirect("/app/users", "Invited "+email+".")
}

func roleName(r string) string {
	switch r {
	case "owner":
		return "an owner"
	case "analyst":
		return "an analyst"
	}
	return "a viewer"
}

func (s *Server) userUpdate(c *Call) error {
	id, role, remove := c.R.PathValue("id"), c.R.PostFormValue("role"), c.R.PostFormValue("remove") == "1"
	if !uuidLike(id) || (!remove && !validRole(role)) {
		return Bad("Choose a role.")
	}
	err := c.Tx(func(tx *sql.Tx) error {
		var owners int
		if err := tx.QueryRow(`SELECT count(*) FROM pqr.app_user WHERE tenant_id = $1 AND role = 'owner' AND removed_at IS NULL AND id <> $2`, c.P.Tenant, id).Scan(&owners); err != nil {
			return err
		}
		var cur string
		if err := tx.QueryRow(`SELECT role FROM pqr.app_user WHERE id = $1 AND tenant_id = $2`, id, c.P.Tenant).Scan(&cur); err != nil {
			return err
		}
		if cur == "owner" && owners == 0 && (remove || role != "owner") {
			return Bad("An organisation keeps at least one owner. Make someone else an owner first.")
		}
		q, action, detail := `UPDATE pqr.app_user SET role = $3 WHERE id = $1 AND tenant_id = $2`, "user.role", cur+" to "+role
		args := []any{id, c.P.Tenant, role}
		if remove {
			q, action, detail, args = `UPDATE pqr.app_user SET removed_at = now() WHERE id = $1 AND tenant_id = $2`, "user.remove", "", []any{id, c.P.Tenant}
		}
		if _, err := tx.Exec(q, args...); err != nil {
			return err
		}
		// A role change is written to the audit log in the same transaction.
		return tenancy.Audit(c.R.Context(), tx, c.P, action, "user:"+id, detail)
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/users", "Saved.")
}

// ---------------------------------------------------------------- settings

type settingsPage struct {
	Name, Profile, From string
	Z                   float64
	RequiredBy          sql.NullTime
	Profiles            []string
	Flags               map[string]bool
}

func (s *Server) settings(c *Call) error {
	p := settingsPage{Profiles: score.ProfileNames(), Flags: map[string]bool{}}
	err := c.Tx(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT name, profile, coalesce(campaign_from, ''), horizon_z::float8, required_by FROM pqr.tenant WHERE id = $1`, c.P.Tenant).
			Scan(&p.Name, &p.Profile, &p.From, &p.Z, &p.RequiredBy); err != nil {
			return err
		}
		rs, err := tx.Query(`SELECT flag, enabled FROM pqr.tenant_flag WHERE tenant_id = $1`, c.P.Tenant)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var f string
			var on bool
			if err := rs.Scan(&f, &on); err != nil {
				return err
			}
			p.Flags[f] = on
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	return c.render("settings", "Settings", p)
}

func (s *Server) settingsUpdate(c *Call) error {
	prof := c.R.PostFormValue("profile")
	if _, err := score.LookupProfile(prof); err != nil {
		return Bad("Choose one of the profiles.")
	}
	z, err := strconv.ParseFloat(c.R.PostFormValue("z"), 64)
	if err != nil || z <= 0 || z > 50 {
		return Bad("The planning horizon is a number of years, from 1 to 50.")
	}
	var req any
	if v := c.R.PostFormValue("required_by"); v != "" {
		d, err := time.Parse("2006-01-02", v)
		if err != nil {
			return Bad("The required date should look like 2029-06-30.")
		}
		req = d
	}
	from := strings.TrimSpace(c.R.PostFormValue("from"))
	if len(from) > 120 || strings.ContainsAny(from, "\r\n<>") {
		return Bad("The sender name is too long or has characters mail cannot carry.")
	}
	err = c.Tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE pqr.tenant SET profile = $2, horizon_z = $3, required_by = $4, campaign_from = NULLIF($5, '') WHERE id = $1`,
			c.P.Tenant, prof, z, req, from); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "settings.update", "tenant:"+c.P.Tenant, fmt.Sprintf("profile %s, z %g", prof, z))
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/settings", "Saved. Ratings are recomputed with the next run.")
}

// auditExport is the owner's audit trail as CSV: each entry with the
// canonical text its hash covers, so each entry's hash can be recomputed:
// hash = SHA-256(prev || canonical). The chain itself spans every tenant;
// staff verify it whole (pqr.audit_verify).
func (s *Server) auditExport(c *Call) error {
	c.W.Header().Set("Content-Type", "text/csv; charset=utf-8")
	c.W.Header().Set("Content-Disposition", `attachment; filename="audit.csv"`)
	w := csv.NewWriter(c.W)
	_ = w.Write([]string{"seq", "at", "actor", "action", "object", "detail", "canonical", "prev", "hash"})
	err := c.Tx(func(tx *sql.Tx) error {
		rs, err := tx.Query(`SELECT seq, at, actor, action, object, detail,
			pqr.audit_canonical(seq, at, tenant_id, supplier_id, actor, action, object, detail), prev, hash
			FROM pqr.audit_log WHERE tenant_id = $1 ORDER BY seq`, c.P.Tenant)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var seq int64
			var at time.Time
			var actor, action, object, detail, canon string
			var prev, h []byte
			if err := rs.Scan(&seq, &at, &actor, &action, &object, &detail, &canon, &prev, &h); err != nil {
				return err
			}
			if err := w.Write([]string{strconv.FormatInt(seq, 10), at.UTC().Format(time.RFC3339Nano), csvSafe(actor), csvSafe(action),
				csvSafe(object), csvSafe(detail), csvSafe(canon), hex.EncodeToString(prev), hex.EncodeToString(h)}); err != nil {
				return err
			}
		}
		return rs.Err()
	})
	w.Flush()
	if err != nil {
		http.Error(c.W, "export failed", http.StatusInternalServerError)
	}
	return nil
}

// csvSafe keeps a spreadsheet from reading a cell as a formula.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
