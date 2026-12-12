// Package data is the licensed data API for rating and risk platforms
// (Stage 6 plan, "The data API for platforms"), served under /data/v1/ and
// described by openapi.json. A platform authenticates with one of its two
// keys; each request then runs as the platform (platform.Tx), where the
// database's policies decide what it sees: a supplier's graded evidence
// and the observations of its public and declared endpoints, only while
// that supplier's grant to the platform is active, and never a buyer's
// data. Each successful request is metered once, by the platform's
// Idempotency-Key or one we make, in the same transaction as its reads.
package data

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/platform"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/tenancy"
)

//go:embed openapi.json
var Spec []byte

// Pages reads a converted document's page images.
type Pages interface {
	Get(ctx context.Context, key string) ([]byte, error)
}

// Server is the data API.
type Server struct {
	DB    *sql.DB // as pqr_app, which may switch to pqr_platform
	Pages Pages   // nil: documents' pages are not served
	Now   func() time.Time
	Log   *slog.Logger
}

// Limits: 10 requests a second a platform (a burst of 20), 1,000 records a
// page.
var (
	Rate, Burst = 10.0, 20.0
	PageMax     = 1000
)

// Route is one operation.
type Route struct {
	Method, Path string // a ServeMux pattern under /data/v1
	Op           string // its operationId in openapi.json
	H            func(c *Call) (int, error)
}

// Call is one authenticated request; H writes its answer with c.JSON or
// c.W, and returns how many records it delivered.
type Call struct {
	W        http.ResponseWriter
	R        *http.Request
	Platform string
	Request  string // the metering key
	route    string
	tx       *sql.Tx
	s        *Server
	out      any
	png      []byte
}

// Error is an error response.
type Error struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Retry   int    `json:"-"`
}

func (e *Error) Error() string { return e.Message }

func fail(status int, code, f string, a ...any) *Error {
	return &Error{Status: status, Code: code, Message: fmt.Sprintf(f, a...)}
}

var errNotFound = fail(http.StatusNotFound, "not_found", "There is no such object, or no supplier has granted you access to it.")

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
		{"GET", "/data/v1/suppliers", "listSuppliers", s.suppliers},
		{"GET", "/data/v1/suppliers/{id}/evidence", "listEvidence", s.evidence},
		{"GET", "/data/v1/suppliers/{id}/observations", "listObservations", s.observations},
		{"GET", "/data/v1/changes", "listChanges", s.changes},
		{"GET", "/data/v1/revocations", "listRevocations", s.revocations},
		{"GET", "/data/v1/artefacts/{id}", "getDocument", s.artefact},
		{"GET", "/data/v1/artefacts/{id}/pages/{n}", "getDocumentPage", s.artefactPage},
	}
}

// Handler serves /data/v1/.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /data/v1/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(Spec)
	})
	for _, rt := range s.Routes() {
		rt := rt
		mux.HandleFunc(rt.Method+" "+rt.Path, func(w http.ResponseWriter, r *http.Request) { s.serve(rt, w, r) })
	}
	mux.HandleFunc("/data/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, fail(http.StatusNotFound, "not_found", "No such route. See /data/v1/openapi.json."))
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
		w.Header().Set("WWW-Authenticate", `Bearer realm="pqr-data"`)
	}
	if e.Retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(e.Retry))
	}
	writeJSON(w, e.Status, map[string]any{"error": e})
}

func (s *Server) serve(rt Route, w http.ResponseWriter, r *http.Request) {
	c := &Call{W: w, R: r, s: s, route: rt.Op}
	err := func() error {
		if err := s.authenticate(c); err != nil {
			return err
		}
		var fresh bool
		err := platform.Tx(r.Context(), s.DB, c.Platform, func(tx *sql.Tx) error {
			c.tx = tx
			n, err := rt.H(c)
			if err != nil {
				return err
			}
			fresh, err = platform.Meter(r.Context(), tx, c.Request, rt.Op, n)
			return err
		})
		if err != nil {
			return err
		}
		w.Header().Set("Request-Id", c.Request)
		if !fresh {
			w.Header().Set("Idempotent-Replayed", "true") // counted once, with the first
		}
		if c.png != nil {
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(c.png)
			return nil
		}
		writeJSON(w, http.StatusOK, c.out)
		return nil
	}()
	if err == nil {
		return
	}
	var e *Error
	var pe *pq.Error
	switch {
	case errors.As(err, &e):
	case errors.Is(err, sql.ErrNoRows):
		e = errNotFound
	case errors.As(err, &pe) && (pe.Code == "42501" || pe.Code == "22P02"):
		e = errNotFound
	default:
		s.log().Error("data api", "route", rt.Op, "platform", c.Platform, "err", err)
		e = fail(http.StatusInternalServerError, "internal", "Something went wrong on our side. It has been logged.")
	}
	writeError(w, e)
}

// authenticate checks the key, as the service, and the platform's rate.
func (s *Server) authenticate(c *Call) error {
	tok, ok := strings.CutPrefix(c.R.Header.Get("Authorization"), "Bearer ")
	id, shaped := platform.ParseKey(strings.TrimSpace(tok))
	if !ok || !shaped {
		return fail(http.StatusUnauthorized, "unauthorized", "Send your platform key: Authorization: Bearer pqd_...")
	}
	var plat string
	var wait float64
	err := tenancy.Tx(c.R.Context(), s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var hash []byte
		var revoked, live bool
		err := tx.QueryRowContext(c.R.Context(), `SELECT platform_id::text, secret_sha256, revoked, platform_ok FROM pqr.platform_key_lookup($1)`, id).
			Scan(&plat, &hash, &revoked, &live)
		if errors.Is(err, sql.ErrNoRows) {
			plat = ""
			return nil
		}
		if err != nil {
			return err
		}
		if !platform.Matches(strings.TrimSpace(tok), hash) || revoked || !live {
			plat = ""
			return nil
		}
		if err := tx.QueryRowContext(c.R.Context(), `SELECT wait_s FROM pqr.take($1, $2, $3)`, pq.StringArray{"data:platform:" + plat},
			pq.Float64Array{Rate}, pq.Float64Array{Burst}).Scan(&wait); err != nil {
			return err
		}
		_, err = tx.ExecContext(c.R.Context(), `SELECT pqr.platform_key_used($1)`, id)
		return err
	})
	if err != nil {
		return err
	}
	if plat == "" {
		return fail(http.StatusUnauthorized, "unauthorized", "The key is not valid or has been revoked.")
	}
	if wait > 0 {
		e := fail(http.StatusTooManyRequests, "rate_limited", "At most %g requests a second. Slow down and retry.", Rate)
		e.Retry = int(wait) + 1
		return e
	}
	c.Platform = plat
	c.Request, _ = platform.RequestID(c.R.Header.Get("Idempotency-Key"))
	return nil
}

// ---------------------------------------------------------------- answers

// Basis is what every answer says it was made under: the method and the
// profile behind each grade.
type Basis struct {
	Method  string `json:"method"`
	Profile string `json:"profile"`
}

func basis() Basis {
	ms := score.Methods()
	b := Basis{Method: ms[len(ms)-1].Version, Profile: score.DefaultProfile}
	if p, err := score.LookupProfile(score.DefaultProfile); err == nil {
		b.Profile = p.Name + "@" + p.Version
	}
	return b
}

// Page is a page of records with the cursor for the next.
type Page[T any] struct {
	Basis
	Data       []T    `json:"data"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// cursor is the position after the last record of a page: its time, its
// kind and its identifier, opaque to the platform.
type cursor struct {
	At   time.Time `json:"t"`
	Kind string    `json:"k,omitempty"`
	ID   string    `json:"i"`
}

func (c cursor) String() string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func parseCursor(s string) (cursor, error) {
	var c cursor
	if s == "" {
		return c, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) > 300 || json.Unmarshal(b, &c) != nil || len(c.ID) > 100 || len(c.Kind) > 20 {
		return c, fail(http.StatusBadRequest, "bad_cursor", "The cursor is not one we gave you.")
	}
	return c, nil
}

func (c *Call) limit() (int, error) {
	v := c.R.URL.Query().Get("limit")
	if v == "" {
		return PageMax, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > PageMax {
		return 0, fail(http.StatusBadRequest, "bad_limit", "limit is between 1 and %d.", PageMax)
	}
	return n, nil
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (c *Call) id() (string, error) {
	id := c.R.PathValue("id")
	if !uuidRE.MatchString(id) {
		return "", errNotFound
	}
	return id, nil
}

// visibleSupplier: the supplier exists for this platform (it has granted
// something).
func (c *Call) visibleSupplier(id string) error {
	var x string
	return c.tx.QueryRowContext(c.R.Context(), `SELECT id::text FROM pqr.supplier WHERE id = $1`, id).Scan(&x)
}

// Supplier is a supplier that has granted this platform access.
type Supplier struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Domain    string    `json:"domain"`
	Scope     string    `json:"scope"`               // all: all its graded evidence and observations; documents: the documents named
	Documents []string  `json:"documents,omitempty"` // the documents granted one by one
	GrantedAt time.Time `json:"granted_at"`          // the earliest live grant
}

func (s *Server) suppliers(c *Call) (int, error) {
	cur, err := parseCursor(c.R.URL.Query().Get("cursor"))
	if err != nil {
		return 0, err
	}
	n, err := c.limit()
	if err != nil {
		return 0, err
	}
	ctx := c.R.Context()
	rs, err := c.tx.QueryContext(ctx, `SELECT s.id::text, s.name, s.domain FROM pqr.supplier s
		WHERE ($1 = '' OR s.id > $1::uuid) ORDER BY s.id LIMIT $2`, cur.ID, n+1)
	if err != nil {
		return 0, err
	}
	var out []Supplier
	idx := map[string]int{}
	for rs.Next() {
		var x Supplier
		if err := rs.Scan(&x.ID, &x.Name, &x.Domain); err != nil {
			rs.Close()
			return 0, err
		}
		idx[x.ID] = len(out)
		out = append(out, x)
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return 0, err
	}
	page := Page[Supplier]{Basis: basis()}
	if len(out) > n {
		out = out[:n]
		page.NextCursor = cursor{ID: out[n-1].ID}.String()
	}
	ids := make([]string, len(out))
	for i, x := range out {
		ids[i] = x.ID
	}
	rs, err = c.tx.QueryContext(ctx, `SELECT supplier_id::text, coalesce(artefact_id::text, ''), granted_at FROM pqr.platform_grant
		WHERE revoked_at IS NULL AND supplier_id = ANY($1::uuid[]) ORDER BY granted_at`, pq.StringArray(ids))
	if err != nil {
		return 0, err
	}
	defer rs.Close()
	for rs.Next() {
		var sup, art string
		var at time.Time
		if err := rs.Scan(&sup, &art, &at); err != nil {
			return 0, err
		}
		i, ok := idx[sup]
		if !ok || i >= len(out) {
			continue
		}
		x := &out[i]
		if x.GrantedAt.IsZero() || at.Before(x.GrantedAt) {
			x.GrantedAt = at
		}
		if art == "" {
			x.Scope = "all"
		} else {
			x.Documents = append(x.Documents, art)
		}
	}
	for i := range out {
		if out[i].Scope == "" {
			out[i].Scope = "documents"
		}
	}
	page.Data = nonNil(out)
	c.out = page
	return len(out), rs.Err()
}

// Evidence is one graded item: what the grade is of, the grade, the rubric
// level, when, and how (by the signer, a verifier or an assessor).
type Evidence struct {
	ID       string    `json:"id"`
	Supplier string    `json:"supplier"`
	Question string    `json:"question"`
	Grade    string    `json:"grade"` // E0 to E4
	Level    int       `json:"grade_level"`
	Rubric   float64   `json:"rubric"`
	GradedAt time.Time `json:"graded_at"`
	Source   string    `json:"source"`
	Verifier string    `json:"verifier,omitempty"`
	Document *string   `json:"document"` // the document it relies on, when a grant names it
	Method   string    `json:"method"`
}

func (s *Server) evidence(c *Call) (int, error) {
	id, err := c.id()
	if err != nil {
		return 0, err
	}
	if err := c.visibleSupplier(id); err != nil {
		return 0, err
	}
	cur, err := parseCursor(c.R.URL.Query().Get("cursor"))
	if err != nil {
		return 0, err
	}
	n, err := c.limit()
	if err != nil {
		return 0, err
	}
	b := basis()
	rs, err := c.tx.QueryContext(c.R.Context(), `SELECT q.id::text, q.question_id, q.grade, q.rubric, q.graded_at, q.source, coalesce(q.verifier, ''), a.id::text
		FROM pqr.grade_queue q LEFT JOIN pqr.artefact a ON a.id = q.artefact_id
		WHERE q.supplier_id = $1 AND ($2 = '' OR (q.graded_at, q.id::text) > ($3::timestamptz, $2))
		ORDER BY q.graded_at, q.id LIMIT $4`, id, cur.ID, cur.At, n+1)
	if err != nil {
		return 0, err
	}
	defer rs.Close()
	var out []Evidence
	for rs.Next() {
		var e Evidence
		var doc sql.NullString
		if err := rs.Scan(&e.ID, &e.Question, &e.Level, &e.Rubric, &e.GradedAt, &e.Source, &e.Verifier, &doc); err != nil {
			return 0, err
		}
		e.Supplier, e.Grade, e.Method = id, "E"+strconv.Itoa(e.Level), b.Method
		if doc.Valid {
			e.Document = &doc.String
		}
		out = append(out, e)
	}
	if err := rs.Err(); err != nil {
		return 0, err
	}
	page := Page[Evidence]{Basis: b}
	if len(out) > n {
		out = out[:n]
		page.NextCursor = cursor{At: out[n-1].GradedAt, ID: out[n-1].ID}.String()
	}
	page.Data = nonNil(out)
	c.out = page
	return len(out), nil
}

// Observation is one probe's result on one of the supplier's visible
// endpoints.
type Observation struct {
	ID       int64           `json:"id"`
	Host     string          `json:"host"`
	Port     int             `json:"port"`
	Protocol string          `json:"protocol"`
	At       time.Time       `json:"at"`
	Region   string          `json:"region"`
	Probe    string          `json:"probe"`
	Outcome  string          `json:"outcome"`
	Class    string          `json:"class,omitempty"` // hybrid, classical, failed
	Detail   json.RawMessage `json:"detail"`
}

// DefaultSince is how far back observations go when since is not given.
const DefaultSince = 30 * 24 * time.Hour

func (s *Server) observations(c *Call) (int, error) {
	id, err := c.id()
	if err != nil {
		return 0, err
	}
	if err := c.visibleSupplier(id); err != nil {
		return 0, err
	}
	since := s.now().Add(-DefaultSince)
	if v := c.R.URL.Query().Get("since"); v != "" {
		if since, err = time.Parse(time.RFC3339, v); err != nil {
			return 0, fail(http.StatusBadRequest, "bad_since", "since is a time in RFC 3339, such as 2028-02-01T00:00:00Z.")
		}
	}
	cur, err := parseCursor(c.R.URL.Query().Get("cursor"))
	if err != nil {
		return 0, err
	}
	n, err := c.limit()
	if err != nil {
		return 0, err
	}
	rs, err := c.tx.QueryContext(c.R.Context(), `SELECT o.id, t.host, t.port, t.protocol, o.at, o.region, o.probe, o.outcome, coalesce(o.class, ''), o.detail
		FROM pqr.observation o JOIN pqr.target t ON t.id = o.target_id
		WHERE EXISTS (SELECT 1 FROM pqr.endpoint e WHERE e.supplier_id = $1 AND e.host = t.host AND e.port = t.port AND e.protocol = t.protocol)
		  AND o.at > $2 AND ($3 = '' OR (o.at, o.id) > ($4::timestamptz, $3::bigint))
		ORDER BY o.at, o.id LIMIT $5`, id, since, cur.ID, cur.At, n+1)
	if err != nil {
		return 0, err
	}
	defer rs.Close()
	var out []Observation
	for rs.Next() {
		var o Observation
		var d []byte
		if err := rs.Scan(&o.ID, &o.Host, &o.Port, &o.Protocol, &o.At, &o.Region, &o.Probe, &o.Outcome, &o.Class, &d); err != nil {
			return 0, err
		}
		o.Detail = d
		out = append(out, o)
	}
	if err := rs.Err(); err != nil {
		return 0, err
	}
	page := Page[Observation]{Basis: basis()}
	if len(out) > n {
		out = out[:n]
		page.NextCursor = cursor{At: out[n-1].At, ID: strconv.FormatInt(out[n-1].ID, 10)}.String()
	}
	page.Data = nonNil(out)
	c.out = page
	return len(out), nil
}

// Change is one thing to fetch again: a new grant (fetch the supplier's
// evidence and observations), a new grade, or an endpoint's latest
// observation.
type Change struct {
	Kind     string    `json:"kind"` // grant, evidence, observation
	ID       string    `json:"id"`   // the grant, the graded item, or the endpoint
	Supplier string    `json:"supplier"`
	At       time.Time `json:"at"`
	Host     string    `json:"host,omitempty"`
	Port     int       `json:"port,omitempty"`
	Protocol string    `json:"protocol,omitempty"`
	Class    string    `json:"class,omitempty"`
}

func (s *Server) changes(c *Call) (int, error) {
	cur, err := parseCursor(c.R.URL.Query().Get("cursor"))
	if err != nil {
		return 0, err
	}
	n, err := c.limit()
	if err != nil {
		return 0, err
	}
	if cur.At.IsZero() {
		cur.At = time.Unix(0, 0).UTC()
	}
	ctx := c.R.Context()
	// Each source in (time, kind, id) order after the cursor; the page is
	// the first n of the three merged.
	q := `SELECT * FROM (
		  SELECT 'evidence' AS kind, q.id::text AS id, q.supplier_id::text AS supplier, q.graded_at AS at, '' AS host, 0 AS port, '' AS protocol, '' AS class
		    FROM pqr.grade_queue q WHERE (q.graded_at, 'evidence', q.id::text) > ($1, $2, $3)
		    ORDER BY q.graded_at, q.id LIMIT $4) a
		UNION ALL SELECT * FROM (
		  SELECT 'grant', g.id::text, g.supplier_id::text, g.granted_at, '', 0, '', ''
		    FROM pqr.platform_grant g WHERE g.revoked_at IS NULL AND (g.granted_at, 'grant', g.id::text) > ($1, $2, $3)
		    ORDER BY g.granted_at, g.id LIMIT $4) b
		UNION ALL SELECT * FROM (
		  SELECT 'observation', e.id::text, e.supplier_id::text, st.observed_at, e.host, e.port, e.protocol, coalesce(st.class, '')
		    FROM pqr.endpoint e JOIN pqr.target t ON t.host = e.host AND t.port = e.port AND t.protocol = e.protocol
		    JOIN pqr.observation_state st ON st.target_id = t.id
		   WHERE st.observed_at IS NOT NULL AND (st.observed_at, 'observation', e.id::text) > ($1, $2, $3)
		   ORDER BY st.observed_at, e.id LIMIT $4) c
		ORDER BY 4, 1, 2 LIMIT $4`
	rs, err := c.tx.QueryContext(ctx, q, cur.At, cur.Kind, cur.ID, n+1)
	if err != nil {
		return 0, err
	}
	defer rs.Close()
	var out []Change
	for rs.Next() {
		var x Change
		if err := rs.Scan(&x.Kind, &x.ID, &x.Supplier, &x.At, &x.Host, &x.Port, &x.Protocol, &x.Class); err != nil {
			return 0, err
		}
		out = append(out, x)
	}
	if err := rs.Err(); err != nil {
		return 0, err
	}
	page := Page[Change]{Basis: basis()}
	if len(out) > n {
		out = out[:n]
	}
	if len(out) > 0 {
		last := out[len(out)-1]
		page.NextCursor = cursor{At: last.At, Kind: last.Kind, ID: last.ID}.String()
	} else if c.R.URL.Query().Get("cursor") != "" {
		page.NextCursor = c.R.URL.Query().Get("cursor") // nothing new: keep it
	}
	page.Data = nonNil(out)
	c.out = page
	return len(out), nil
}

// Revocation is a grant the supplier revoked: delete what it covered
// within 30 days (the licence).
type Revocation struct {
	Grant     string    `json:"grant"`
	Supplier  string    `json:"supplier"`
	Scope     string    `json:"scope"`              // all, or document
	Document  string    `json:"document,omitempty"` // the document, for a document's grant
	RevokedAt time.Time `json:"revoked_at"`
}

func (s *Server) revocations(c *Call) (int, error) {
	cur, err := parseCursor(c.R.URL.Query().Get("cursor"))
	if err != nil {
		return 0, err
	}
	n, err := c.limit()
	if err != nil {
		return 0, err
	}
	rs, err := c.tx.QueryContext(c.R.Context(), `SELECT g.id::text, g.supplier_id::text, coalesce(g.artefact_id::text, ''), g.revoked_at
		FROM pqr.platform_grant g WHERE g.revoked_at IS NOT NULL AND ($1 = '' OR (g.revoked_at, g.id::text) > ($2::timestamptz, $1))
		ORDER BY g.revoked_at, g.id LIMIT $3`, cur.ID, cur.At, n+1)
	if err != nil {
		return 0, err
	}
	defer rs.Close()
	var out []Revocation
	for rs.Next() {
		var x Revocation
		if err := rs.Scan(&x.Grant, &x.Supplier, &x.Document, &x.RevokedAt); err != nil {
			return 0, err
		}
		x.Scope = "all"
		if x.Document != "" {
			x.Scope = "document"
		}
		out = append(out, x)
	}
	if err := rs.Err(); err != nil {
		return 0, err
	}
	page := Page[Revocation]{Basis: basis()}
	if len(out) > n {
		out = out[:n]
	}
	if len(out) > 0 {
		last := out[len(out)-1]
		page.NextCursor = cursor{At: last.RevokedAt, ID: last.Grant}.String()
	} else if c.R.URL.Query().Get("cursor") != "" {
		page.NextCursor = c.R.URL.Query().Get("cursor")
	}
	page.Data = nonNil(out)
	c.out = page
	return len(out), nil
}

// Document is a document a grant names, with the grades that rely on it.
type Document struct {
	ID          string     `json:"id"`
	Supplier    string     `json:"supplier"`
	Filename    string     `json:"filename"`
	Type        string     `json:"type"`
	Size        int64      `json:"size"`
	SHA256      string     `json:"sha256"`
	Pages       int        `json:"pages"`
	ConvertedAt time.Time  `json:"converted_at"`
	Evidence    []Evidence `json:"evidence"`
	Basis
}

func (s *Server) artefact(c *Call) (int, error) {
	id, err := c.id()
	if err != nil {
		return 0, err
	}
	var d Document
	var typ, sum sql.NullString
	var size sql.NullInt64
	var pages sql.NullInt64
	var conv sql.NullTime
	if err := c.tx.QueryRowContext(c.R.Context(), `SELECT id::text, supplier_id::text, filename, detected_type, size, sha256, pages, converted_at
		FROM pqr.artefact WHERE id = $1`, id).Scan(&d.ID, &d.Supplier, &d.Filename, &typ, &size, &sum, &pages, &conv); err != nil {
		return 0, err
	}
	d.Type, d.Size, d.SHA256, d.Pages, d.ConvertedAt, d.Basis = typ.String, size.Int64, sum.String, int(pages.Int64), conv.Time, basis()
	rs, err := c.tx.QueryContext(c.R.Context(), `SELECT id::text, question_id, grade, rubric, graded_at, source, coalesce(verifier, '')
		FROM pqr.grade_queue WHERE artefact_id = $1 ORDER BY graded_at, id`, id)
	if err != nil {
		return 0, err
	}
	defer rs.Close()
	for rs.Next() {
		var e Evidence
		if err := rs.Scan(&e.ID, &e.Question, &e.Level, &e.Rubric, &e.GradedAt, &e.Source, &e.Verifier); err != nil {
			return 0, err
		}
		e.Supplier, e.Grade, e.Method, e.Document = d.Supplier, "E"+strconv.Itoa(e.Level), d.Method, &d.ID
		d.Evidence = append(d.Evidence, e)
	}
	d.Evidence = nonNil(d.Evidence)
	c.out = d
	return 1, rs.Err()
}

func (s *Server) artefactPage(c *Call) (int, error) {
	id, err := c.id()
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(c.R.PathValue("n"))
	if err != nil || n < 1 {
		return 0, errNotFound
	}
	var pages sql.NullInt64
	if err := c.tx.QueryRowContext(c.R.Context(), `SELECT pages FROM pqr.artefact WHERE id = $1`, id).Scan(&pages); err != nil {
		return 0, err
	}
	if int64(n) > pages.Int64 || s.Pages == nil {
		return 0, errNotFound
	}
	b, err := s.Pages.Get(c.R.Context(), evidence.PageKey(id, n))
	if err != nil {
		return 0, err
	}
	c.png = b
	return 1, nil
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
