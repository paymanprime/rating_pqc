package app

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/tenancy"
	"github.com/paymanprime/rating_pqc/verify/e4"
)

// Signed-handshake evidence (Stage 4 plan, "Signed-handshake evidence"): a
// supplier, or a buyer for a supplier on its list, asks for a one-time
// challenge; the supplier runs the evidence container inside its network; the
// container uploads the record to /evidence/v1/records, which the challenge
// alone authorises.

// Evidence is the server's signed-handshake side; nil turns it off.
type Evidence struct {
	Service *e4.Service
	Image   string // the container image, by digest, for the command line
	Upload  string // the public upload address
	// On reports the global "signed_handshake" flag.
	On func(ctx context.Context) (bool, error)
}

func (s *Server) evidenceRoutes() []Route {
	return []Route{
		{"GET", "/portal/evidence", SupplierWho, "", s.portalEvidence},
		{"POST", "/portal/evidence/challenges", SupplierWho, "", s.portalChallenge},
		{"POST", "/portal/evidence/records", SupplierWho, "", s.portalRecord},
		{"POST", "/app/suppliers/{id}/challenges", BuyerWrite, "handshake", s.buyerChallenge},
	}
}

type challengeRow struct {
	Value, Endpoint, Protocol, Command string
	Expires                            time.Time
	Used                               bool
	ByBuyer                            bool
}

type evidenceRow struct {
	ID, Endpoint, Protocol, KEX, Reason, HostKey, Checker string
	Passed                                                bool
	Agrees                                                sql.NullBool
	At                                                    time.Time
	Offer                                                 []string
}

type portalEvidencePage struct {
	Off        bool
	Endpoints  []string
	Challenges []challengeRow
	Evidence   []evidenceRow
	Verified   []verificationRow
	Label      string
}

type verificationRow struct {
	Question, Kind, Summary string
	Passed                  bool
	Grade                   sql.NullInt64
	At                      time.Time
	Findings                []map[string]string
}

func (s *Server) evidenceOn(c *Call) (bool, error) {
	if s.Evidence == nil || s.Evidence.Service == nil {
		return false, nil
	}
	if s.Evidence.On == nil {
		return true, nil
	}
	return s.Evidence.On(c.R.Context())
}

func (s *Server) command(protocol, host string, port int, value []byte) string {
	img := "pqr-evidence"
	up := "https://<this site>/evidence/v1/records"
	if s.Evidence != nil {
		if s.Evidence.Image != "" {
			img = s.Evidence.Image
		}
		if s.Evidence.Upload != "" {
			up = s.Evidence.Upload
		}
	}
	return e4.Command(img, protocol, host, port, value, up)
}

func (s *Server) loadEvidence(tx *sql.Tx, supplier, tenant string) ([]challengeRow, []evidenceRow, error) {
	q := `SELECT value, endpoint, protocol, expires_at, used_at IS NOT NULL, tenant_id IS NOT NULL FROM pqr.challenge
		WHERE supplier_id = $1 AND (expires_at > now() - interval '7 days' OR used_at IS NOT NULL) ORDER BY issued_at DESC LIMIT 50`
	rs, err := tx.Query(q, supplier)
	if err != nil {
		return nil, nil, err
	}
	var chs []challengeRow
	for rs.Next() {
		var ch challengeRow
		var v []byte
		if err := rs.Scan(&v, &ch.Endpoint, &ch.Protocol, &ch.Expires, &ch.Used, &ch.ByBuyer); err != nil {
			rs.Close()
			return nil, nil, err
		}
		ch.Value = hex.EncodeToString(v)
		if !ch.Used && ch.Expires.After(time.Now()) {
			host, port := ch.Endpoint, 443
			if ch.Protocol == "ssh" {
				host, port, _ = e4.SplitAddr(ch.Endpoint, 22)
			}
			ch.Command = s.command(ch.Protocol, host, port, v)
		}
		chs = append(chs, ch)
	}
	rs.Close()
	rs, err = tx.Query(`SELECT id::text, endpoint, protocol, coalesce(kex, ''), reason, coalesce(host_key, ''), checker, passed, agrees,
		checked_at, offer FROM pqr.handshake_evidence WHERE supplier_id = $1 AND ($2 = '' OR tenant_id IS NULL OR tenant_id::text = $2)
		ORDER BY checked_at DESC LIMIT 50`, supplier, tenant)
	if err != nil {
		return nil, nil, err
	}
	defer rs.Close()
	var evs []evidenceRow
	for rs.Next() {
		var ev evidenceRow
		if err := rs.Scan(&ev.ID, &ev.Endpoint, &ev.Protocol, &ev.KEX, &ev.Reason, &ev.HostKey, &ev.Checker, &ev.Passed, &ev.Agrees,
			&ev.At, pq.Array(&ev.Offer)); err != nil {
			return nil, nil, err
		}
		evs = append(evs, ev)
	}
	return chs, evs, rs.Err()
}

func loadVerifications(tx *sql.Tx, supplier string) ([]verificationRow, error) {
	rs, err := tx.Query(`SELECT question_id, kind, summary, passed, grade, created_at, findings FROM pqr.verification
		WHERE supplier_id = $1 ORDER BY created_at DESC LIMIT 50`, supplier)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []verificationRow
	for rs.Next() {
		var v verificationRow
		var f []byte
		if err := rs.Scan(&v.Question, &v.Kind, &v.Summary, &v.Passed, &v.Grade, &v.At, &f); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(f, &v.Findings)
		out = append(out, v)
	}
	return out, rs.Err()
}

func (s *Server) portalEvidence(c *Call) error {
	on, err := s.evidenceOn(c)
	if err != nil {
		return err
	}
	p := portalEvidencePage{Off: !on, Label: e4.Label}
	err = c.Tx(func(tx *sql.Tx) error {
		rs, err := tx.Query(`SELECT DISTINCT host || ':' || port || '/' || protocol FROM pqr.endpoint WHERE supplier_id = $1
			AND removed_at IS NULL ORDER BY 1`, c.P.Supplier)
		if err != nil {
			return err
		}
		for rs.Next() {
			var x string
			_ = rs.Scan(&x)
			p.Endpoints = append(p.Endpoints, x)
		}
		rs.Close()
		if p.Challenges, p.Evidence, err = s.loadEvidence(tx, c.P.Supplier, ""); err != nil {
			return err
		}
		p.Verified, err = loadVerifications(tx, c.P.Supplier)
		return err
	})
	if err != nil {
		return err
	}
	return c.render("portal_evidence", "Verified evidence", p)
}

// readEndpoint reads the protocol, host and port fields of a challenge form.
func readEndpoint(r *http.Request) (protocol, host string, port int, err error) {
	protocol = r.PostFormValue("protocol")
	def := 443
	switch protocol {
	case "tls":
	case "ssh":
		def = 22
	default:
		return "", "", 0, &userError{http.StatusBadRequest, "Choose TLS or SSH."}
	}
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(r.PostFormValue("host"), ".")))
	port = def
	if p := strings.TrimSpace(r.PostFormValue("port")); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return "", "", 0, &userError{http.StatusBadRequest, "The port must be a number from 1 to 65535."}
		}
	}
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " /@\\") || (strings.Contains(host, ":") && net.ParseIP(host) == nil) {
		return "", "", 0, &userError{http.StatusBadRequest, "Give the endpoint's host name (or address, for SSH)."}
	}
	return protocol, host, port, nil
}

func (s *Server) portalChallenge(c *Call) error {
	if on, err := s.evidenceOn(c); err != nil || !on {
		return orOff(err)
	}
	protocol, host, port, err := readEndpoint(c.R)
	if err != nil {
		return err
	}
	err = c.Tx(func(tx *sql.Tx) error {
		_, _, _, err := e4.Issue(c.R.Context(), tx, c.P.Supplier, protocol, host, port)
		return err
	})
	if err != nil {
		return err
	}
	return c.redirect("/portal/evidence", "Challenge issued for "+host+": run the command below within 24 hours.")
}

func orOff(err error) error {
	if err != nil {
		return err
	}
	return &userError{http.StatusNotFound, "Signed-handshake evidence is not switched on yet."}
}

// portalRecord takes a record the container wrote to a file (-out).
func (s *Server) portalRecord(c *Call) error {
	if on, err := s.evidenceOn(c); err != nil || !on {
		return orOff(err)
	}
	f, _, err := c.R.FormFile("record")
	if err != nil {
		return &userError{http.StatusBadRequest, "Choose the record file the container wrote."}
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, e4.MaxUpload+1))
	if err != nil {
		return err
	}
	res, err := s.Evidence.Service.Check(c.R.Context(), raw)
	if errors.Is(err, e4.ErrRefused) {
		return &userError{http.StatusUnprocessableEntity, "The record was refused: " + strings.TrimPrefix(err.Error(), "record refused: ")}
	}
	if err != nil {
		return err
	}
	if !res.Passed {
		return c.redirect("/portal/evidence", "The record was checked and refused: "+trimTo(res.Reason, 150))
	}
	return c.redirect("/portal/evidence", "Accepted: "+res.KEX+" on "+res.Endpoint+".")
}

func trimTo(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

type buyerChallengePage struct {
	Supplier, Endpoint, Command, Value string
	Expires                            time.Time
}

// buyerChallenge issues a challenge on a supplier on the buyer's list, for
// the buyer to send it (a contract's right to re-test).
func (s *Server) buyerChallenge(c *Call) error {
	if on, err := s.evidenceOn(c); err != nil || !on {
		return orOff(err)
	}
	protocol, host, port, err := readEndpoint(c.R)
	if err != nil {
		return err
	}
	var p buyerChallengePage
	err = c.Tx(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT s.name FROM pqr.supplier s JOIN pqr.tenant_supplier ts ON ts.supplier_id = s.id
			WHERE s.id = $1 AND ts.tenant_id = $2`, c.R.PathValue("id"), c.P.Tenant).Scan(&p.Supplier); err != nil {
			return err
		}
		v, ep, exp, err := e4.Issue(c.R.Context(), tx, c.R.PathValue("id"), protocol, host, port)
		if err != nil {
			return err
		}
		p.Endpoint, p.Expires, p.Value, p.Command = ep, exp, hex.EncodeToString(v), s.command(protocol, host, port, v)
		return tenancy.Audit(c.R.Context(), tx, c.P, "evidence.challenge", "supplier:"+c.R.PathValue("id"), ep)
	})
	if err != nil {
		return err
	}
	return c.render("buyer_challenge", "Signed-handshake challenge", p)
}

// EvidenceHandler serves the container's uploads: POST /evidence/v1/records.
// No session: the challenge inside the record authorises it, once.
func (s *Server) EvidenceHandler() http.Handler {
	return s.headers(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		reply := func(code int, v any) {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(v)
		}
		if r.Method != http.MethodPost {
			reply(http.StatusMethodNotAllowed, map[string]string{"error": "POST a record"})
			return
		}
		on, err := s.evidenceOn(&Call{R: r, S: s})
		if err != nil || !on {
			reply(http.StatusNotFound, map[string]string{"error": "signed-handshake evidence is not switched on"})
			return
		}
		if !s.limiter.allow("evidence:"+clientIP(r), 30, time.Hour, s.now()) {
			reply(http.StatusTooManyRequests, map[string]string{"error": "too many uploads from this address; try again later"})
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, e4.MaxUpload))
		if err != nil {
			reply(http.StatusRequestEntityTooLarge, map[string]string{"error": "record too large"})
			return
		}
		res, err := s.Evidence.Service.Check(r.Context(), raw)
		switch {
		case errors.Is(err, e4.ErrRefused):
			reply(http.StatusBadRequest, map[string]string{"error": err.Error()})
		case err != nil:
			s.Log.Error("evidence", "err", err)
			reply(http.StatusInternalServerError, map[string]string{"error": "the record could not be checked; try again"})
		case !res.Passed:
			reply(http.StatusUnprocessableEntity, res)
		default:
			reply(http.StatusOK, res)
		}
	}))
}
