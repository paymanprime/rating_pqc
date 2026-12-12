package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/export"
	"github.com/paymanprime/rating_pqc/export/pack"
	"github.com/paymanprime/rating_pqc/ratings"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Exports is the regulator-pack side (Stage 4 plan, "Outputs for buyers").
type Exports struct {
	Get  func(ctx context.Context, key string) ([]byte, error) // the reports bucket
	Keys func(ctx context.Context) ([]byte, error)             // the published keys file
}

// Limits on asking for packs: a pack takes minutes of rendering.
const (
	maxQueuedExports = 2
	maxExportsPerDay = 20
)

func (s *Server) exportRoutes() []Route {
	return []Route{
		{"GET", "/app/exports", BuyerRead, "exports", s.exports},
		{"POST", "/app/exports", BuyerWrite, "exports", s.exportCreate},
		{"GET", "/app/exports/{id}/download", BuyerRead, "exports", s.exportDownload},
		{"GET", "/app/suppliers/{id}/clauses", BuyerRead, "exports", s.clauses},
	}
}

type exportRow struct {
	ID, State, Error string
	AsOf, Requested  time.Time
	Ready            sql.NullTime
	Files            sql.NullInt64
	Bytes            sql.NullInt64
}

type exportsPage struct {
	Exports  []exportRow
	Today    string
	Mappings []pack.Mapping
}

func (s *Server) exports(c *Call) error {
	p := exportsPage{Today: s.now().UTC().Format("2006-01-02")}
	ms, err := pack.LoadMappings()
	if err != nil {
		return err
	}
	p.Mappings = ms
	err = c.Tx(func(tx *sql.Tx) error {
		rs, err := tx.Query(`SELECT id::text, as_of, requested_at, state, coalesce(error, ''), ready_at, files, bytes
			FROM pqr.export WHERE tenant_id = $1 ORDER BY requested_at DESC LIMIT 100`, c.P.Tenant)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var r exportRow
			if err := rs.Scan(&r.ID, &r.AsOf, &r.Requested, &r.State, &r.Error, &r.Ready, &r.Files, &r.Bytes); err != nil {
				return err
			}
			p.Exports = append(p.Exports, r)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	return c.render("exports", "Regulator packs", p)
}

func (s *Server) exportCreate(c *Call) error {
	asOf, err := time.Parse("2006-01-02", c.R.PostFormValue("as_of"))
	today := s.now().UTC().Truncate(24 * time.Hour)
	if err != nil || asOf.After(today) || asOf.Before(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		return Bad("Choose a date from 1 January 2026 to today.")
	}
	var id string
	err = c.Tx(func(tx *sql.Tx) error {
		var queued, today int
		if err := tx.QueryRow(`SELECT count(*) FILTER (WHERE state = 'queued'), count(*) FILTER (WHERE requested_at > now() - interval '1 day')
			FROM pqr.export WHERE tenant_id = $1`, c.P.Tenant).Scan(&queued, &today); err != nil {
			return err
		}
		if queued >= maxQueuedExports {
			return Bad("%d packs are already being built. Wait for one to finish.", queued)
		}
		if today >= maxExportsPerDay {
			return Bad("Your organisation has asked for %d packs in the last day, the most we build. Try again tomorrow.", today)
		}
		if err := tx.QueryRow(`INSERT INTO pqr.export (tenant_id, as_of, requested_by) VALUES ($1, $2, $3) RETURNING id::text`,
			c.P.Tenant, asOf, c.P.User).Scan(&id); err != nil {
			return err
		}
		if err := export.Enqueue(c.R.Context(), tx, c.P.Tenant, id); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "export.create", "export:"+id, "as of "+asOf.Format("2006-01-02"))
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/exports", "The pack is being built. It usually takes a few minutes.")
}

func (s *Server) exportDownload(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) || s.Exports == nil || s.Exports.Get == nil {
		return ErrNotFound
	}
	var asOf time.Time
	if err := c.Tx(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT as_of FROM pqr.export WHERE id = $1 AND tenant_id = $2 AND state = 'ready'`, id, c.P.Tenant).Scan(&asOf)
	}); err != nil {
		return err
	}
	b, err := s.Exports.Get(c.R.Context(), export.Key(c.P.Tenant, id))
	if err != nil {
		return err
	}
	h := c.W.Header()
	h.Set("Content-Type", "application/zip")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="pqr-regulator-pack-%s.zip"`, asOf.Format("2006-01-02")))
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("Cache-Control", "private, no-store")
	_, err = c.W.Write(b)
	return err
}

// ExportKeysHandler serves the published export keys, /export-keys.json.
func (s *Server) ExportKeysHandler() http.Handler {
	return s.headers(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Exports == nil || s.Exports.Keys == nil {
			http.NotFound(w, r)
			return
		}
		b, err := s.Exports.Keys(r.Context())
		if err != nil {
			s.Log.Error("export keys", "err", err)
			http.Error(w, "The keys are not available just now.", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		_, _ = w.Write(b)
	}))
}

// ---------------------------------------------------------------- contract clauses

type filledClause struct {
	Title, Version, Status, Text, Endpoint string
	Approved                               bool
}

type clausesPage struct {
	ID, Name, FixBy string
	Notice          int
	Clauses         []filledClause
	Missing         string
}

// Retest is the buyer's right to re-test, as the clauses state it.
const clauseRetest = "by the Customer's rating provider's probes, or by a signed-handshake challenge issued by the Customer's rating provider"

// clauses fills the contract-clause templates from the supplier's
// findings: a remediation clause for each in-scope endpoint seen without a
// post-quantum group or with a dated break, and a signed-handshake clause
// for each in-scope endpoint our probes have never reached.
func (s *Server) clauses(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return ErrNotFound
	}
	p := clausesPage{ID: id, Notice: 30}
	q := c.R.URL.Query()
	if v := q.Get("notice"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 365 {
			return Bad("The notice period is 1 to 365 days.")
		}
		p.Notice = n
	}
	var required sql.NullTime
	var eps []endpointRow
	var findings []byte
	err := c.Tx(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT s.name, ts.required_by FROM pqr.tenant_supplier ts
			JOIN pqr.supplier s ON s.id = ts.supplier_id WHERE ts.tenant_id = $1 AND ts.supplier_id = $2`, c.P.Tenant, id).Scan(&p.Name, &required); err != nil {
			return err
		}
		var err error
		if eps, err = loadEndpoints(tx, c.P.Tenant, id); err != nil {
			return err
		}
		err = tx.QueryRow(`SELECT findings FROM pqr.rating WHERE tenant_id = $1 AND supplier_id = $2 ORDER BY computed_at DESC LIMIT 1`,
			c.P.Tenant, id).Scan(&findings)
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	})
	if err != nil {
		return err
	}
	fixBy := time.Time{}
	if v := q.Get("fix_by"); v != "" {
		t, err := time.Parse("2006-01-02", v)
		if err != nil {
			return Bad("Give the date as a date.")
		}
		fixBy = t
	} else if required.Valid {
		fixBy = required.Time
	}
	if fixBy.IsZero() {
		p.Missing = "Choose the date by which the supplier must fix the findings."
		return c.render("clauses", "Contract clauses", p)
	}
	p.FixBy = fixBy.Format("2006-01-02")
	dated := map[string]string{}
	for _, f := range parseFindings(findings) {
		if f.Code == "DATED" {
			dated[f.Ref] = f.Detail
		}
	}
	cs, err := pack.LoadClauses()
	if err != nil {
		return err
	}
	byID := map[string]pack.Clause{}
	for _, cl := range cs {
		byID[cl.ID] = cl
	}
	vals := func(ep string) map[string]string {
		return map[string]string{"supplier": p.Name, "endpoint": ep, "fix_by": fixBy.Format("2 January 2006"),
			"notice_days": strconv.Itoa(p.Notice), "retest": clauseRetest}
	}
	for _, e := range eps {
		if e.Excluded {
			continue
		}
		ref := ratings.EndpointID(e.Host, e.Port, e.Protocol)
		var finding string
		switch {
		case dated[ref] != "":
			finding = "a dated break under rule " + dated[ref]
		case e.ObservedAt.Valid && e.Class == "classical":
			finding = "key establishment without a post-quantum group"
			if e.Majority != "" {
				finding += " (observed: " + e.Majority + ")"
			}
		case !e.ObservedAt.Valid && e.Declared:
			cl, ok := byID["signed-handshake"]
			if !ok {
				continue
			}
			text, err := cl.Fill(vals(ref))
			if err != nil {
				return err
			}
			p.Clauses = append(p.Clauses, filledClause{Title: cl.Title, Version: cl.Version, Status: cl.Status, Text: text, Endpoint: ref, Approved: cl.Approved()})
			continue
		default:
			continue
		}
		cl, ok := byID["remediation"]
		if !ok {
			continue
		}
		v := vals(ref)
		v["finding"] = finding
		v["evidence"] = "a re-measurement of " + ref + " by the Customer's rating provider showing a hybrid post-quantum key-establishment group or, where its probes cannot reach " + ref + ", E4 evidence in answer to a signed-handshake challenge"
		text, err := cl.Fill(v)
		if err != nil {
			return err
		}
		p.Clauses = append(p.Clauses, filledClause{Title: cl.Title, Version: cl.Version, Status: cl.Status, Text: text, Endpoint: ref, Approved: cl.Approved()})
	}
	return c.render("clauses", "Contract clauses", p)
}

type clauseFinding struct {
	Code   string `json:"code"`
	Ref    string `json:"ref"`
	Detail string `json:"detail"`
}

func parseFindings(b []byte) []clauseFinding {
	var fs []clauseFinding
	if len(b) == 0 {
		return nil
	}
	_ = json.Unmarshal(b, &fs)
	for i := range fs {
		fs[i].Ref = strings.TrimSpace(fs[i].Ref)
	}
	return fs
}
