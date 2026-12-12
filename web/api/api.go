// Package api is the REST API (Stage 4 plan, "API, keys and webhooks"),
// described by openapi.json (OpenAPI 3.1). It runs the same operations as
// the signed-in application (package buyer), in a transaction that acts as
// the key's tenant: a write key as an analyst, a read key as a viewer, each
// attributed to the person who made the key. Keys are checked against the
// stored hash in constant time, then for revocation, expiry and scope; rate
// limits apply per key and per tenant, in the database, and bulk import has
// its own lower limit.
package api

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/buyer"
	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/export"
	"github.com/paymanprime/rating_pqc/region"
	"github.com/paymanprime/rating_pqc/residency"
	"github.com/paymanprime/rating_pqc/tenancy"
	"github.com/paymanprime/rating_pqc/web/api/apiauth"
)

//go:embed openapi.json
var Spec []byte

// Server is the API.
type Server struct {
	DB    *sql.DB // as pqr_app
	Bank  *evidence.Bank
	Packs func(ctx context.Context, key string) ([]byte, error) // the exports bucket; nil: packs are not served
	// Region is this stack's region and the others' base URLs (Stage 5): a
	// key for a tenant that lives elsewhere is answered 421, never served.
	Region region.Config
	Now    func() time.Time
	Log    *slog.Logger
}

// Bucket is a token bucket: Rate tokens a second, at most Burst.
type Bucket struct{ Rate, Burst float64 }

// The limits.
var (
	PerKey    = Bucket{Rate: 5, Burst: 50}
	PerTenant = Bucket{Rate: 10, Burst: 100}
	Import    = Bucket{Rate: 1.0 / 60, Burst: 5} // bulk import, per tenant: one a minute, five at once
)

// MaxBody bounds a request body; an import may be up to the importer's limit.
const MaxBody = 1 << 20

// Route is one operation.
type Route struct {
	Method, Path string // Path under /api/v1, a ServeMux pattern
	Scope        string // read or write; "" for the public specification
	Import       bool   // the bulk-import limit applies
	Op           string // its operationId in openapi.json
	H            func(c *Call) error
}

// Call is one authorised request.
type Call struct {
	W   http.ResponseWriter
	R   *http.Request
	P   tenancy.Principal
	Key string // the key's identifier
	s   *Server
}

// Tx runs f as the key's principal.
func (c *Call) Tx(f func(*sql.Tx) error) error { return tenancy.Tx(c.R.Context(), c.s.DB, c.P, f) }

// Error is an error response.
type Error struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
	BaseURL string `json:"base_url,omitempty"` // 421: where this key's organisation is served
	Retry   int    `json:"-"`                  // seconds, for 429
}

// misdirected is the answer for a tenant served in another region.
func misdirected(region, base string) *Error {
	e := fail(http.StatusMisdirectedRequest, "misdirected", "This organisation's data is held in the %s region. Send requests to its base URL.", region)
	if base != "" {
		e.BaseURL = base + "/api/v1"
	}
	return e
}

func (e *Error) Error() string { return e.Message }

func fail(status int, code, f string, a ...any) *Error {
	return &Error{Status: status, Code: code, Message: fmt.Sprintf(f, a...)}
}

var errNotFound = fail(http.StatusNotFound, "not_found", "There is no such object, or this key may not see it.")

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// Routes is the route table; the specification test reads it.
func (s *Server) Routes() []Route {
	return []Route{
		{"GET", "/api/v1/openapi.json", "", false, "getSpecification", s.spec},
		{"GET", "/api/v1/suppliers", "read", false, "listSuppliers", s.listSuppliers},
		{"POST", "/api/v1/suppliers:import", "write", true, "importSuppliers", s.importSuppliers},
		{"GET", "/api/v1/suppliers/{id}/rating", "read", false, "getRating", s.rating},
		{"GET", "/api/v1/suppliers/{id}/findings", "read", false, "getFindings", s.findings},
		{"POST", "/api/v1/relationships/{id}/endpoints", "write", false, "declareEndpoints", s.declare},
		{"POST", "/api/v1/campaigns", "write", false, "startCampaigns", s.campaigns},
		{"GET", "/api/v1/exports/regulator-pack", "read", false, "getRegulatorPack", s.regulatorPack},
		{"GET", "/api/v1/exports/{id}", "read", false, "getExport", s.exportStatus},
		{"GET", "/api/v1/exports/{id}/pack.zip", "read", false, "downloadExport", s.exportDownload},
		// Stage 6: the audit-log export (Enterprise).
		{"GET", "/api/v1/audit/events", "audit", false, "listAuditEvents", s.auditEvents},
		{"GET", "/api/v1/audit/checkpoints", "audit", false, "listAuditCheckpoints", s.auditCheckpoints},
	}
}

// Handler serves /api/v1/.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.Routes() {
		rt := rt
		mux.HandleFunc(rt.Method+" "+rt.Path, func(w http.ResponseWriter, r *http.Request) { s.serve(rt, w, r) })
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, fail(http.StatusNotFound, "not_found", "No such route. See /api/v1/openapi.json."))
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, e *Error) {
	if e.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="pqr"`)
	}
	if e.Retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(e.Retry))
	}
	writeJSON(w, e.Status, map[string]any{"error": e})
}

func (s *Server) serve(rt Route, w http.ResponseWriter, r *http.Request) {
	c := &Call{W: w, R: r, s: s}
	err := func() error {
		if rt.Scope == "" {
			return rt.H(c)
		}
		if err := s.authorize(c, rt); err != nil {
			return err
		}
		return rt.H(c)
	}()
	if err == nil {
		return
	}
	var e *Error
	var ue *buyer.UserError
	var pe *pq.Error
	switch {
	case errors.As(err, &e):
	case errors.As(err, &ue):
		e = fail(http.StatusUnprocessableEntity, "invalid", "%s", ue.Msg)
	case errors.Is(err, buyer.ErrNotFound), errors.Is(err, sql.ErrNoRows):
		e = errNotFound
	case errors.As(err, &pe) && (pe.Code == "42501" || pe.Code == "22P02" || pe.Code == "23503"):
		e = errNotFound // a row security refusal or a malformed identifier: nothing to see
	default:
		s.log().Error("api", "route", rt.Op, "key", c.Key, "err", err)
		e = fail(http.StatusInternalServerError, "internal", "Something went wrong on our side. It has been logged.")
	}
	writeError(w, e)
}

// authorize checks the bearer key, its scope and the limits, as the
// service, then sets the call's principal.
func (s *Server) authorize(c *Call, rt Route) error {
	tok, ok := strings.CutPrefix(c.R.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		return fail(http.StatusUnauthorized, "unauthorized", "Send an API key: Authorization: Bearer pqr_...")
	}
	parts := strings.SplitN(tok, "_", 3)
	if len(parts) != 3 || len(parts[1]) != 24 {
		return fail(http.StatusUnauthorized, "unauthorized", "The API key is not valid.")
	}
	id := parts[1]
	now := s.now()
	var key apiauth.Key
	var creator string
	var creatorOK bool
	var wait float64
	err := tenancy.Tx(c.R.Context(), s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var hash []byte
		var scopes pq.StringArray
		var expires, revoked sql.NullTime
		err := tx.QueryRowContext(c.R.Context(), `SELECT tenant_id::text, scopes, secret_sha256, expires_at, revoked_at, created_by::text, creator_ok
			FROM pqr.api_key_lookup($1)`, id).Scan(&key.Tenant, &scopes, &hash, &expires, &revoked, &creator, &creatorOK)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		key.ID, key.Scopes, key.Revoked = id, scopes, revoked.Valid
		copy(key.Hash[:], hash)
		key.Expires = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
		if expires.Valid {
			key.Expires = expires.Time
		}
		return nil
	})
	if err != nil {
		return err
	}
	local := s.Region.Local
	if local == "" {
		local = residency.US
	}
	if key.ID == "" {
		// Not a key this stack holds: if its identifier names another
		// region, say where to send it.
		if r := region.KeyRegion(id); r != local {
			return misdirected(r, s.Region.URLs[r])
		}
	}
	k, err := apiauth.Authorize(tok, rt.Scope, now, func(string) (apiauth.Key, bool) { return key, key.ID == id })
	switch {
	case errors.Is(err, apiauth.ErrKey) || (err == nil && !creatorOK):
		return fail(http.StatusUnauthorized, "unauthorized", "The API key is not valid, has expired or has been revoked.")
	case err != nil:
		return fail(http.StatusForbidden, "forbidden", "This key may not %s; it needs the %s scope.", rt.Scope, rt.Scope)
	}
	// A key this stack holds for a tenant that has moved: the directory decides.
	if r, base, err := s.Region.Elsewhere(c.R.Context(), s.DB, k.Tenant); err != nil {
		return err
	} else if r != "" {
		return misdirected(r, base)
	}
	// The limits: per key and per tenant, and bulk import's own.
	keys := []string{"api:key:" + id, "api:tenant:" + k.Tenant}
	rates := []float64{PerKey.Rate, PerTenant.Rate}
	bursts := []float64{PerKey.Burst, PerTenant.Burst}
	if rt.Import {
		keys, rates, bursts = append(keys, "api:import:"+k.Tenant), append(rates, Import.Rate), append(bursts, Import.Burst)
	}
	err = tenancy.Tx(c.R.Context(), s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(c.R.Context(), `SELECT wait_s FROM pqr.take($1, $2, $3)`, pq.StringArray(keys), pq.Float64Array(rates),
			pq.Float64Array(bursts)).Scan(&wait); err != nil {
			return err
		}
		_, err := tx.ExecContext(c.R.Context(), `SELECT pqr.api_key_used($1)`, id)
		return err
	})
	if err != nil {
		return err
	}
	if wait > 0 {
		e := fail(http.StatusTooManyRequests, "rate_limited", "Too many requests. Try again in %d seconds.", int(math.Ceil(wait)))
		e.Retry = int(math.Ceil(wait))
		return e
	}
	role := tenancy.Viewer
	for _, sc := range k.Scopes {
		if sc == "write" {
			role = tenancy.Analyst
		}
	}
	c.Key = id
	c.P = tenancy.Principal{Tenant: k.Tenant, User: creator, Role: role, Actor: "api:" + id}
	var on bool
	if err := c.Tx(func(tx *sql.Tx) error {
		return tx.QueryRowContext(c.R.Context(), `SELECT EXISTS (SELECT 1 FROM pqr.tenant_flag WHERE tenant_id = $1 AND flag = 'api' AND enabled)`,
			k.Tenant).Scan(&on)
	}); err != nil {
		return err
	}
	if !on {
		return fail(http.StatusForbidden, "api_off", "The API is not turned on for your organisation.")
	}
	return nil
}

// ---------------------------------------------------------------- handlers

func (s *Server) spec(c *Call) error {
	c.W.Header().Set("Content-Type", "application/json")
	c.W.Header().Set("Cache-Control", "public, max-age=3600")
	c.W.Header().Set("Access-Control-Allow-Origin", "*")
	_, err := c.W.Write(Spec)
	return err
}

func (s *Server) listSuppliers(c *Call) error {
	var rs []buyer.Rating
	if err := c.Tx(func(tx *sql.Tx) error {
		var err error
		rs, err = buyer.Ratings(c.R.Context(), tx, c.P.Tenant, "")
		return err
	}); err != nil {
		return err
	}
	for i := range rs {
		rs[i].Findings = nil
	}
	if rs == nil {
		rs = []buyer.Rating{}
	}
	writeJSON(c.W, http.StatusOK, map[string]any{"suppliers": rs})
	return nil
}

// ImportSupplier is one supplier in a JSON import.
type ImportSupplier struct {
	Name      string   `json:"name"`
	Domain    string   `json:"domain"`
	Tier      int      `json:"tier"`
	Endpoints []string `json:"endpoints"`
	Service   string   `json:"service"`
}

func (s *Server) importSuppliers(c *Call) error {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(c.R.Header.Get("Content-Type"), ";")[0]))
	body, err := io.ReadAll(io.LimitReader(c.R.Body, evidence.MaxImportBytes+1))
	if err != nil {
		return err
	}
	if len(body) > evidence.MaxImportBytes {
		return fail(http.StatusRequestEntityTooLarge, "too_large", "The import is larger than %d bytes.", evidence.MaxImportBytes)
	}
	switch ct {
	case "text/csv":
	case "application/json":
		var in struct {
			Suppliers []ImportSupplier `json:"suppliers"`
		}
		d := json.NewDecoder(strings.NewReader(string(body)))
		d.DisallowUnknownFields()
		if err := d.Decode(&in); err != nil {
			return fail(http.StatusBadRequest, "bad_request", "The body is not the import's JSON: %v.", err)
		}
		if len(in.Suppliers) == 0 || len(in.Suppliers) > 10000 {
			return fail(http.StatusUnprocessableEntity, "invalid", "Give one to 10,000 suppliers.")
		}
		var b strings.Builder
		w := csv.NewWriter(&b)
		_ = w.Write([]string{"name", "domain", "tier", "endpoints", "service"})
		for _, x := range in.Suppliers {
			tier := ""
			if x.Tier != 0 {
				tier = strconv.Itoa(x.Tier)
			}
			_ = w.Write([]string{x.Name, x.Domain, tier, strings.Join(x.Endpoints, ";"), x.Service})
		}
		w.Flush()
		body = []byte(b.String())
	default:
		return fail(http.StatusUnsupportedMediaType, "unsupported_media_type", "Send text/csv (the import template's columns) or application/json.")
	}
	var res *buyer.ImportResult
	if err := c.Tx(func(tx *sql.Tx) error {
		var err error
		res, err = buyer.ImportSuppliers(c.R.Context(), tx, c.P, body, s.now())
		return err
	}); err != nil {
		return err
	}
	if res.Rows == nil {
		res.Rows = []evidence.Row{}
	}
	if res.Problems == nil {
		res.Problems = []evidence.Problem{}
	}
	writeJSON(c.W, http.StatusOK, res)
	return nil
}

func uuidLike(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
				return false
			}
		}
	}
	return true
}

func (s *Server) rating(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return errNotFound
	}
	var rs []buyer.Rating
	if err := c.Tx(func(tx *sql.Tx) error {
		var err error
		rs, err = buyer.Ratings(c.R.Context(), tx, c.P.Tenant, id)
		return err
	}); err != nil {
		return err
	}
	if len(rs) != 1 {
		return errNotFound
	}
	writeJSON(c.W, http.StatusOK, rs[0])
	return nil
}

func (s *Server) findings(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return errNotFound
	}
	var f *buyer.FindingsFile
	if err := c.Tx(func(tx *sql.Tx) error {
		var err error
		f, err = buyer.Findings(c.R.Context(), tx, c.P.Tenant, id)
		return err
	}); err != nil {
		return err
	}
	writeJSON(c.W, http.StatusOK, f)
	return nil
}

func decode(c *Call, v any) error {
	if ct := strings.Split(c.R.Header.Get("Content-Type"), ";")[0]; strings.TrimSpace(ct) != "application/json" {
		return fail(http.StatusUnsupportedMediaType, "unsupported_media_type", "Send application/json.")
	}
	d := json.NewDecoder(io.LimitReader(c.R.Body, MaxBody))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fail(http.StatusBadRequest, "bad_request", "The body is not valid for this operation: %v.", err)
	}
	return nil
}

func (s *Server) declare(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return errNotFound
	}
	var in struct {
		Endpoints []string `json:"endpoints"`
	}
	if err := decode(c, &in); err != nil {
		return err
	}
	var out []evidence.Declared
	if err := c.Tx(func(tx *sql.Tx) error {
		var on bool
		if err := tx.QueryRowContext(c.R.Context(), `SELECT EXISTS (SELECT 1 FROM pqr.tenant_supplier WHERE tenant_id = $1 AND supplier_id = $2)`,
			c.P.Tenant, id).Scan(&on); err != nil {
			return err
		}
		if !on {
			return errNotFound
		}
		var err error
		out, err = buyer.DeclareEndpoints(c.R.Context(), tx, c.P, id, in.Endpoints)
		return err
	}); err != nil {
		return err
	}
	type ep struct {
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Protocol string `json:"protocol"`
		Role     string `json:"role"`
	}
	eps := make([]ep, len(out))
	for i, d := range out {
		eps[i] = ep{d.Host, d.Port, d.Protocol, d.Role}
	}
	writeJSON(c.W, http.StatusCreated, map[string]any{"supplier": id, "declared": eps})
	return nil
}

// CampaignRequest asks one supplier contact for evidence.
type CampaignRequest struct {
	Supplier string `json:"supplier"`
	Email    string `json:"email"`
	TimeZone string `json:"time_zone"`
	Date     string `json:"date"`
}

func (s *Server) campaigns(c *Call) error {
	var in struct {
		Campaigns []CampaignRequest `json:"campaigns"`
	}
	if err := decode(c, &in); err != nil {
		return err
	}
	if len(in.Campaigns) == 0 || len(in.Campaigns) > 100 {
		return fail(http.StatusUnprocessableEntity, "invalid", "Give one to 100 campaigns.")
	}
	type out struct {
		ID       string    `json:"id"`
		Supplier string    `json:"supplier"`
		SendAt   time.Time `json:"send_at"`
	}
	var res []out
	err := c.Tx(func(tx *sql.Tx) error {
		for i, r := range in.Campaigns {
			if !uuidLike(r.Supplier) {
				return fail(http.StatusUnprocessableEntity, "invalid", "Campaign %d: give the supplier's identifier.", i+1)
			}
			id, at, err := buyer.CreateCampaign(c.R.Context(), tx, c.P, s.Bank, buyer.Campaign{Supplier: r.Supplier, Email: r.Email,
				Zone: r.TimeZone, Day: r.Date}, s.now())
			var ue *buyer.UserError
			if errors.As(err, &ue) {
				return fail(http.StatusUnprocessableEntity, "invalid", "Campaign %d: %s", i+1, ue.Msg)
			}
			if errors.Is(err, buyer.ErrNotFound) {
				return fail(http.StatusNotFound, "not_found", "Campaign %d: that supplier is not on your list.", i+1)
			}
			if err != nil {
				return err
			}
			res = append(res, out{id, r.Supplier, at.UTC()})
		}
		return nil
	})
	if err != nil {
		return err
	}
	writeJSON(c.W, http.StatusCreated, map[string]any{"campaigns": res})
	return nil
}

// ExportStatus is a pack's state.
type ExportStatus struct {
	ID        string     `json:"id"`
	AsOf      string     `json:"as_of"`
	Status    string     `json:"status"` // queued, ready, failed
	Requested time.Time  `json:"requested_at"`
	Ready     *time.Time `json:"ready_at,omitempty"`
	Files     *int64     `json:"files,omitempty"`
	Manifest  string     `json:"manifest_sha256,omitempty"`
	Error     string     `json:"error,omitempty"`
	Download  string     `json:"download,omitempty"`
}

func loadExport(ctx context.Context, tx *sql.Tx, tenant, where string, arg any) (*ExportStatus, error) {
	var e ExportStatus
	var asOf time.Time
	var ready sql.NullTime
	var files sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT id::text, as_of, state, requested_at, ready_at, files, coalesce(manifest_sha256, ''), coalesce(error, '')
		FROM pqr.export WHERE tenant_id = $1 AND `+where+` ORDER BY requested_at DESC LIMIT 1`, tenant, arg).
		Scan(&e.ID, &asOf, &e.Status, &e.Requested, &ready, &files, &e.Manifest, &e.Error)
	if err != nil {
		return nil, err
	}
	e.AsOf = asOf.Format("2006-01-02")
	if ready.Valid {
		e.Ready = &ready.Time
	}
	if files.Valid {
		e.Files = &files.Int64
	}
	if e.Status == "ready" {
		e.Download = "/api/v1/exports/" + e.ID + "/pack.zip"
	}
	return &e, nil
}

// regulatorPack returns the pack as of a date: the bundle if one is ready,
// else its state; with a write key, a pack not yet asked for is queued.
func (s *Server) regulatorPack(c *Call) error {
	asOf, err := time.Parse("2006-01-02", c.R.URL.Query().Get("as_of"))
	if err != nil {
		return fail(http.StatusBadRequest, "bad_request", "Give as_of as a date, for example as_of=2027-03-15.")
	}
	var e *ExportStatus
	err = c.Tx(func(tx *sql.Tx) error {
		var err error
		e, err = loadExport(c.R.Context(), tx, c.P.Tenant, `as_of = $2 AND state <> 'failed'`, asOf)
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if c.P.Role != tenancy.Analyst {
			return fail(http.StatusNotFound, "not_found", "No pack as of %s has been asked for; a write key may ask for one.", asOf.Format("2006-01-02"))
		}
		id, err := buyer.RequestExport(c.R.Context(), tx, c.P, asOf, s.now())
		if err != nil {
			return err
		}
		e, err = loadExport(c.R.Context(), tx, c.P.Tenant, `id = $2`, id)
		return err
	})
	if err != nil {
		return err
	}
	if e.Status == "ready" {
		return s.sendPack(c, e)
	}
	c.W.Header().Set("Location", "/api/v1/exports/"+e.ID)
	c.W.Header().Set("Retry-After", "60")
	writeJSON(c.W, http.StatusAccepted, e)
	return nil
}

func (s *Server) exportStatus(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return errNotFound
	}
	var e *ExportStatus
	if err := c.Tx(func(tx *sql.Tx) error {
		var err error
		e, err = loadExport(c.R.Context(), tx, c.P.Tenant, `id = $2`, id)
		return err
	}); err != nil {
		return err
	}
	writeJSON(c.W, http.StatusOK, e)
	return nil
}

func (s *Server) exportDownload(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return errNotFound
	}
	var e *ExportStatus
	if err := c.Tx(func(tx *sql.Tx) error {
		var err error
		e, err = loadExport(c.R.Context(), tx, c.P.Tenant, `id = $2 AND state = 'ready'`, id)
		return err
	}); err != nil {
		return err
	}
	return s.sendPack(c, e)
}

func (s *Server) sendPack(c *Call, e *ExportStatus) error {
	if s.Packs == nil {
		return errNotFound
	}
	b, err := s.Packs(c.R.Context(), export.Key(c.P.Tenant, e.ID))
	if err != nil {
		return err
	}
	h := c.W.Header()
	h.Set("Content-Type", "application/zip")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="pqr-regulator-pack-%s.zip"`, e.AsOf))
	h.Set("PQR-Manifest-SHA256", e.Manifest)
	_, err = c.W.Write(b)
	return err
}
