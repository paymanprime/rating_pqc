package app

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"database/sql"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/grading"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/verify/pqcmm"
)

// The signer's grading queue (Stage 3 plan, "Grading in January"). The
// signer signs in through the company's identity provider with a hardware
// security key (OpenID Connect; the ID token's amr claim must name one), and
// the queue reads the database as pqr_grader, which sees the queue, the
// queued answers and artefacts, and nothing of any tenant.

// StaffAuth is the signer's single sign-on.
type StaffAuth struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string          // https://<domain>/staff/callback
	Allowed      map[string]bool // staff email addresses
	RequireAMR   []string        // the ID token's amr must contain one: "hwk" (hardware key) by default
	Key          []byte          // signs the staff cookies
	Insecure     bool
	HTTP         *http.Client
	Now          func() time.Time

	mu      sync.Mutex
	meta    *oidcMeta
	keys    map[string]crypto.PublicKey
	fetched time.Time
}

type oidcMeta struct {
	Issuer string `json:"issuer"`
	Auth   string `json:"authorization_endpoint"`
	Token  string `json:"token_endpoint"`
	JWKS   string `json:"jwks_uri"`
}

type staffSession struct {
	Email string `json:"email"`
	Name  string `json:"name"`
	Exp   int64  `json:"exp"`
}

// Impact reports how grading an item would move each affected buyer's band:
// the ratings package supplies it. Nil skips the band check.
type Impact func(ctx context.Context, queueID string, rubric float64, grade int) ([]BandChange, error)

// BandChange is one buyer's band before and after a grade. Buyers are not
// named to the signer.
type BandChange struct {
	From, To string
}

func (a *StaffAuth) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *StaffAuth) client() *http.Client {
	if a.HTTP != nil {
		return a.HTTP
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (a *StaffAuth) cookie(n string) string {
	if a.Insecure {
		return "pqr_" + n
	}
	return "__Host-pqr_" + n
}

func (a *StaffAuth) sign(v string) string {
	m := hmac.New(sha256.New, a.Key)
	m.Write([]byte("staff:" + v))
	return v + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (a *StaffAuth) verify(signed string) (string, bool) {
	i := strings.LastIndexByte(signed, '.')
	if i < 0 {
		return "", false
	}
	v := signed[:i]
	return v, hmac.Equal([]byte(signed), []byte(a.sign(v)))
}

func (a *StaffAuth) session(r *http.Request) (*staffSession, bool) {
	ck, err := r.Cookie(a.cookie("staff"))
	if err != nil {
		return nil, false
	}
	v, ok := a.verify(ck.Value)
	if !ok {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil {
		return nil, false
	}
	var s staffSession
	if json.Unmarshal(raw, &s) != nil || a.now().Unix() > s.Exp || !a.Allowed[s.Email] {
		return nil, false
	}
	return &s, true
}

func (a *StaffAuth) metadata(ctx context.Context) (*oidcMeta, map[string]crypto.PublicKey, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.meta != nil && a.now().Sub(a.fetched) < time.Hour {
		return a.meta, a.keys, nil
	}
	var m oidcMeta
	if err := getJSON(ctx, a.client(), strings.TrimSuffix(a.Issuer, "/")+"/.well-known/openid-configuration", &m); err != nil {
		return nil, nil, err
	}
	if m.Issuer != a.Issuer || !strings.HasPrefix(m.Auth, "https://") && !a.Insecure {
		return nil, nil, errors.New("staff sign-in: the identity provider's metadata does not match its issuer")
	}
	var set struct {
		Keys []struct {
			Kty, Kid, Use, Alg, N, E, Crv, X, Y string
		} `json:"keys"`
	}
	if err := getJSON(ctx, a.client(), m.JWKS, &set); err != nil {
		return nil, nil, err
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch k.Kty {
		case "RSA":
			n, err1 := base64.RawURLEncoding.DecodeString(k.N)
			e, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 != nil || err2 != nil || len(n) < 256 {
				continue
			}
			keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		case "EC":
			x, err1 := base64.RawURLEncoding.DecodeString(k.X)
			y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if err1 != nil || err2 != nil {
				continue
			}
			if pub, err := ecKey(k.Crv, x, y); err == nil {
				keys[k.Kid] = pub
			}
		}
	}
	a.meta, a.keys, a.fetched = &m, keys, a.now()
	return a.meta, keys, nil
}

// ecKey reads a JWK's EC public key through crypto/x509, which checks that
// the point is on the curve, without the deprecated big.Int coordinates.
func ecKey(crv string, x, y []byte) (*ecdsa.PublicKey, error) {
	size, oid := 0, asn1.ObjectIdentifier(nil)
	switch crv {
	case "P-256":
		size, oid = 32, asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	case "P-384":
		size, oid = 48, asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	default:
		return nil, errors.New("unsupported curve")
	}
	if len(x) != size || len(y) != size {
		return nil, errors.New("bad coordinate length")
	}
	point := append(append([]byte{4}, x...), y...)
	der, err := asn1.Marshal(struct {
		Algorithm struct{ Algorithm, Curve asn1.ObjectIdentifier }
		Key       asn1.BitString
	}{struct{ Algorithm, Curve asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}, oid}, asn1.BitString{Bytes: point, BitLength: 8 * len(point)}})
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("not an EC key")
	}
	return pub, nil
}

func getJSON(ctx context.Context, c *http.Client, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// VerifyIDToken checks an ID token's signature, issuer, audience, times and
// nonce, and returns its claims.
func (a *StaffAuth) VerifyIDToken(ctx context.Context, tok, nonce string) (map[string]any, error) {
	_, keys, err := a.metadata(ctx)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	var hdr struct{ Alg, Kid string }
	if b, err := base64.RawURLEncoding.DecodeString(parts[0]); err != nil || json.Unmarshal(b, &hdr) != nil {
		return nil, errors.New("bad JWT header")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("bad JWT signature encoding")
	}
	key, ok := keys[hdr.Kid]
	if !ok {
		return nil, fmt.Errorf("unknown signing key %q", hdr.Kid)
	}
	signed := []byte(parts[0] + "." + parts[1])
	switch hdr.Alg {
	case "RS256":
		pub, ok := key.(*rsa.PublicKey)
		h := sha256.Sum256(signed)
		if !ok || rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig) != nil {
			return nil, errors.New("signature does not verify")
		}
	case "ES256", "ES384":
		pub, ok := key.(*ecdsa.PublicKey)
		var digest []byte
		if hdr.Alg == "ES256" {
			h := sha256.Sum256(signed)
			digest = h[:]
		} else {
			h := sha512.Sum384(signed)
			digest = h[:]
		}
		// ES256 is P-256 only and ES384 P-384 only (RFC 7518, 3.4); the
		// signature is r and s at the curve's size each.
		size := map[string]int{"ES256": 32, "ES384": 48}[hdr.Alg]
		if ok && (pub.Curve.Params().BitSize != 8*size || len(sig) != 2*size) {
			ok = false
		}
		n := len(sig) / 2
		if !ok || !ecdsa.Verify(pub, digest, new(big.Int).SetBytes(sig[:n]), new(big.Int).SetBytes(sig[n:])) {
			return nil, errors.New("signature does not verify")
		}
	default:
		return nil, fmt.Errorf("algorithm %q not accepted", hdr.Alg)
	}
	var claims map[string]any
	if b, err := base64.RawURLEncoding.DecodeString(parts[1]); err != nil || json.Unmarshal(b, &claims) != nil {
		return nil, errors.New("bad JWT claims")
	}
	now := float64(a.now().Unix())
	if claims["iss"] != a.Issuer {
		return nil, errors.New("wrong issuer")
	}
	if !audHas(claims["aud"], a.ClientID) {
		return nil, errors.New("wrong audience")
	}
	if exp, _ := claims["exp"].(float64); exp < now {
		return nil, errors.New("expired")
	}
	if iat, _ := claims["iat"].(float64); iat > now+300 {
		return nil, errors.New("issued in the future")
	}
	if claims["nonce"] != nonce {
		return nil, errors.New("wrong nonce")
	}
	return claims, nil
}

func audHas(aud any, id string) bool {
	switch v := aud.(type) {
	case string:
		return v == id
	case []any:
		for _, x := range v {
			if x == id {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------- routes

func (s *Server) staffRoutes() []Route {
	return []Route{
		{"GET", "/staff/signin", Public, "", s.staffSignin},
		{"GET", "/staff/callback", Public, "", s.staffCallback},
		{"POST", "/staff/signout", StaffWho, "", s.staffSignout},
		{"GET", "/staff/{$}", StaffWho, "", s.staffQueue},
		{"GET", "/staff/items/{id}", StaffWho, "", s.staffItem},
		{"POST", "/staff/items/{id}", StaffWho, "", s.staffGrade},
		{"GET", "/staff/items/{id}/pages/{n}", StaffWho, "", s.staffPage},
		{"GET", "/staff/contradictions", StaffWho, "", s.staffContradictions},
		{"POST", "/staff/contradictions/{id}", StaffWho, "", s.staffResolve},
	}
}

func (s *Server) staffSignin(c *Call) error {
	a := s.Staff
	if a == nil {
		return ErrNotFound
	}
	m, _, err := a.metadata(c.R.Context())
	if err != nil {
		return err
	}
	state, _ := randomToken()
	nonce, _ := randomToken()
	verifier, _ := randomToken()
	ch := sha256.Sum256([]byte(verifier))
	http.SetCookie(c.W, &http.Cookie{Name: a.cookie("staffauth"), Value: a.sign(state + "|" + nonce + "|" + verifier), Path: "/",
		HttpOnly: true, Secure: !a.Insecure, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	q := url.Values{"response_type": {"code"}, "client_id": {a.ClientID}, "redirect_uri": {a.RedirectURL},
		"scope": {"openid email profile"}, "state": {state}, "nonce": {nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(ch[:])}, "code_challenge_method": {"S256"}}
	http.Redirect(c.W, c.R, m.Auth+"?"+q.Encode(), http.StatusSeeOther)
	return nil
}

func (s *Server) staffCallback(c *Call) error {
	a := s.Staff
	if a == nil {
		return ErrNotFound
	}
	ck, err := c.R.Cookie(a.cookie("staffauth"))
	if err != nil {
		return Bad("The sign-in took too long. Start again.")
	}
	v, ok := a.verify(ck.Value)
	parts := strings.Split(v, "|")
	if !ok || len(parts) != 3 || c.R.URL.Query().Get("state") != parts[0] {
		return Bad("The sign-in could not be checked. Start again.")
	}
	m, _, err := a.metadata(c.R.Context())
	if err != nil {
		return err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {c.R.URL.Query().Get("code")}, "redirect_uri": {a.RedirectURL},
		"client_id": {a.ClientID}, "client_secret": {a.ClientSecret}, "code_verifier": {parts[2]}}
	req, _ := http.NewRequestWithContext(c.R.Context(), http.MethodPost, m.Token, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := a.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var tr struct {
		IDToken string `json:"id_token"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tr) != nil || tr.IDToken == "" {
		return Bad("The identity provider did not sign you in.")
	}
	claims, err := a.VerifyIDToken(c.R.Context(), tr.IDToken, parts[1])
	if err != nil {
		s.Log.Warn("staff sign-in refused", "err", err)
		return Bad("The sign-in could not be verified.")
	}
	email, _ := claims["email"].(string)
	email = strings.ToLower(email)
	if verified, ok := claims["email_verified"].(bool); (ok && !verified) || !a.Allowed[email] {
		return &userError{http.StatusForbidden, "This account is not a signer."}
	}
	req2 := a.RequireAMR
	if len(req2) == 0 {
		req2 = []string{"hwk"}
	}
	amr, _ := claims["amr"].([]any)
	hw := false
	for _, x := range amr {
		for _, want := range req2 {
			if x == want {
				hw = true
			}
		}
	}
	if !hw {
		return &userError{http.StatusForbidden, "Sign in with your hardware security key: the grading queue requires one."}
	}
	name, _ := claims["name"].(string)
	b, _ := json.Marshal(staffSession{Email: email, Name: name, Exp: a.now().Add(12 * time.Hour).Unix()})
	http.SetCookie(c.W, &http.Cookie{Name: a.cookie("staff"), Value: a.sign(base64.RawURLEncoding.EncodeToString(b)), Path: "/",
		HttpOnly: true, Secure: !a.Insecure, SameSite: http.SameSiteLaxMode, MaxAge: 12 * 3600})
	http.SetCookie(c.W, &http.Cookie{Name: a.cookie("staffauth"), Value: "", Path: "/", MaxAge: -1, Secure: !a.Insecure, HttpOnly: true})
	return c.redirect("/staff/", "")
}

// staffCSRF binds the signer's forms to the staff session.
func (s *Server) staffCSRF(c *Call) string {
	m := hmac.New(sha256.New, s.Staff.Key)
	m.Write([]byte("staff-csrf:" + c.staff.Email + ":" + strconv.FormatInt(c.staff.Exp, 10)))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (s *Server) staffPost(c *Call) error {
	if o := c.R.Header.Get("Origin"); o != "" {
		want, err := url.Parse(s.Cfg.BaseURL)
		if err != nil || !strings.EqualFold(o, want.Scheme+"://"+want.Host) {
			return &userError{http.StatusForbidden, "The form came from another site."}
		}
	}
	if !hmac.Equal([]byte(c.R.PostFormValue("csrf")), []byte(s.staffCSRF(c))) {
		return &userError{http.StatusForbidden, "The form had expired. Reload the page."}
	}
	return nil
}

func (c *Call) staffRender(name, title string, data any) error {
	v := c.view(title, "")
	v.Data, v.CSRF, v.Notice = data, c.S.staffCSRF(c), c.notice()
	c.S.page(c.W, http.StatusOK, name, v)
	return nil
}

func (s *Server) staffSignout(c *Call) error {
	if err := s.staffPost(c); err != nil {
		return err
	}
	http.SetCookie(c.W, &http.Cookie{Name: s.Staff.cookie("staff"), Value: "", Path: "/", MaxAge: -1, Secure: !s.Staff.Insecure, HttpOnly: true})
	return c.redirect("/staff/signin", "")
}

type queueRow struct {
	ID, Question, Supplier, Source, Verifier string
	HeldBy                                   string // an analyst's grade held for a signer
	Queued                                   time.Time
	Pages                                    int
}

func (s *Server) queueRows(c *Call, where string) ([]queueRow, error) {
	rs, err := s.Grader.QueryContext(c.R.Context(), `SELECT q.id::text, q.question_id, q.supplier_id::text, q.source, coalesce(q.verifier, ''),
		q.queued_at, coalesce(a.pages, 0), coalesce(q.held_by, '')
		FROM pqr.grade_queue q LEFT JOIN pqr.artefact a ON a.id = q.artefact_id WHERE `+where+` ORDER BY q.queued_at`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var rows []queueRow
	for rs.Next() {
		var r queueRow
		if err := rs.Scan(&r.ID, &r.Question, &r.Supplier, &r.Source, &r.Verifier, &r.Queued, &r.Pages, &r.HeldBy); err != nil {
			return nil, err
		}
		r.Supplier = r.Supplier[:8]
		rows = append(rows, r)
	}
	return rows, rs.Err()
}

// staffQueue lists what waits for the signer: answers to grade, verified
// grades that would move a band (Stage 4), and the 10% sample of applied
// verified grades to review.
func (s *Server) staffQueue(c *Call) error {
	rows, err := s.queueRows(c, `q.state = 'queued' AND q.held_at IS NULL`)
	if err != nil {
		return err
	}
	held, err := s.queueRows(c, `q.state = 'queued' AND q.held_at IS NOT NULL`)
	if err != nil {
		return err
	}
	sample, err := s.queueRows(c, `q.state = 'graded' AND q.review_sample AND q.reviewed_at IS NULL`)
	if err != nil {
		return err
	}
	var open int
	if err := s.Grader.QueryRowContext(c.R.Context(), `SELECT count(*) FROM pqr.contradiction WHERE resolved_at IS NULL`).Scan(&open); err != nil {
		return err
	}
	return c.staffRender("staff_queue", "Grading queue", map[string]any{"Rows": rows, "Sample": sample, "Contradictions": open, "Held": held,
		"Analyst": s.Analysts[c.staff.Email]})
}

type gradeItem struct {
	ID, Supplier, Body, NAReason, SignedBy, ArtefactID, Filename string
	Q                                                            evidence.Question
	NA, NoAction                                                 bool
	Dated                                                        sql.NullTime
	Confirmed                                                    sql.NullBool
	Pages                                                        []int
	Contradictions                                               []contradictionRow
	State                                                        string
	Changes                                                      []BandChange
	Rubric, Grade, Passage, Reason                               string
	// Stage 4: where a proposed grade came from, and what the verifier found.
	Source, Verifier, Assessor string
	Proposed                   sql.NullInt64
	ProposedRubric             sql.NullFloat64
	Sample, Reviewed           bool
	Verification               *verificationView
	Assessment                 *pqcmm.Result
	// The extraction agent's proposals for this question and document,
	// and the one the signer started from.
	Proposals []proposalView
	From      string
	// Stage 5: an analyst's grade held for a signer (it moves a band), and
	// whether the caller is an analyst.
	Held    *heldGrade
	Analyst bool
}

type heldGrade struct {
	Rubric, Passage, Reason, By string
	Grade                       int
	At                          time.Time
}

type proposalView struct {
	ID, Grade, Reason, State string
	Rubric                   float64
	Quotes                   []string
	Model, Prompt            string
}

type verificationView struct {
	Summary  string
	Passed   bool
	Findings []findingView
}

type findingView struct{ Kind, Endpoint, Detail string }

// Verifier reports an item whose grade a verifier or assessor proposed.
func (g *gradeItem) Verified() bool { return g.Source != "" && g.Source != "signer" }

func (s *Server) loadGradeItem(c *Call, id string) (*gradeItem, error) {
	if !uuidLike(id) {
		return nil, ErrNotFound
	}
	g := &gradeItem{ID: id}
	var qid string
	var art sql.NullString
	var pages int
	var vsum sql.NullString
	var vpassed sql.NullBool
	var vfind []byte
	var hRubric sql.NullFloat64
	var hGrade sql.NullInt64
	var hPassage, hReason, hBy string
	var hAt sql.NullTime
	err := s.Grader.QueryRowContext(c.R.Context(), `SELECT q.question_id, q.supplier_id::text, q.state, a.body, a.not_applicable, a.na_reason, a.no_action,
		a.dated_at, a.signed_by, a.prefill_confirmed, q.artefact_id::text, coalesce(f.filename, ''), coalesce(f.pages, 0),
		q.source, coalesce(q.verifier, ''), coalesce(q.assessor, ''), q.grade, q.rubric::float8, q.review_sample, q.reviewed_at IS NOT NULL,
		v.summary, v.passed, v.findings, q.held_rubric::float8, q.held_grade, coalesce(q.held_passage, ''), coalesce(q.held_reason, ''),
		coalesce(q.held_by, ''), q.held_at
		FROM pqr.grade_queue q JOIN pqr.answer a ON a.id = q.answer_id LEFT JOIN pqr.artefact f ON f.id = q.artefact_id AND f.state = 'converted'
		LEFT JOIN pqr.verification v ON v.id = q.verification_id
		WHERE q.id = $1`, id).Scan(&qid, &g.Supplier, &g.State, &g.Body, &g.NA, &g.NAReason, &g.NoAction, &g.Dated, &g.SignedBy, &g.Confirmed, &art, &g.Filename, &pages,
		&g.Source, &g.Verifier, &g.Assessor, &g.Proposed, &g.ProposedRubric, &g.Sample, &g.Reviewed, &vsum, &vpassed, &vfind,
		&hRubric, &hGrade, &hPassage, &hReason, &hBy, &hAt)
	if err != nil {
		return nil, err
	}
	if hAt.Valid && g.State == "queued" {
		g.Held = &heldGrade{Rubric: strconv.FormatFloat(hRubric.Float64, 'g', -1, 64), Grade: int(hGrade.Int64), Passage: hPassage,
			Reason: hReason, By: hBy, At: hAt.Time}
	}
	g.Analyst = c.staff != nil && s.Analysts[c.staff.Email]
	if vsum.Valid {
		g.Verification = &verificationView{Summary: vsum.String, Passed: vpassed.Bool}
		var fs []findingView
		if json.Unmarshal(vfind, &fs) == nil {
			g.Verification.Findings = fs
		}
	}
	q, ok := s.Bank.Get(qid)
	if !ok {
		return nil, fmt.Errorf("question %s is not in the bank", qid)
	}
	g.Q, g.ArtefactID = *q, art.String
	for i := 1; i <= pages; i++ {
		g.Pages = append(g.Pages, i)
	}
	g.Contradictions, err = s.contradictions(c, `AND x.answer_id = (SELECT answer_id FROM pqr.grade_queue WHERE id = $1)`, id)
	if err != nil || g.ArtefactID == "" {
		return g, err
	}
	rs, err := s.Grader.QueryContext(c.R.Context(), `SELECT p.id::text, p.rubric::float8, p.grade, p.quotes, p.reason, p.state, r.model, r.prompt
		FROM pqr.agent_proposal p JOIN pqr.agent_run r ON r.id = p.run_id
		WHERE p.artefact_id = $1 AND p.question_id = $2 ORDER BY p.created_at DESC LIMIT 5`, g.ArtefactID, qid)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	for rs.Next() {
		var p proposalView
		var grade int
		var quotes []byte
		if err := rs.Scan(&p.ID, &p.Rubric, &grade, &quotes, &p.Reason, &p.State, &p.Model, &p.Prompt); err != nil {
			return nil, err
		}
		p.Grade = fmt.Sprintf("E%d", grade)
		_ = json.Unmarshal(quotes, &p.Quotes)
		g.Proposals = append(g.Proposals, p)
	}
	return g, rs.Err()
}

// proposal finds one of the item's open proposals.
func (g *gradeItem) proposal(id string) *proposalView {
	for i := range g.Proposals {
		if g.Proposals[i].ID == id && g.Proposals[i].State == "proposed" {
			return &g.Proposals[i]
		}
	}
	return nil
}

func (s *Server) staffItem(c *Call) error {
	g, err := s.loadGradeItem(c, c.R.PathValue("id"))
	if err != nil {
		return err
	}
	// Starting from an agent's proposal fills the form in; the signer still
	// reads the pages, and decides.
	if p := g.proposal(c.R.URL.Query().Get("proposal")); p != nil {
		g.From, g.Rubric, g.Grade, g.Reason = p.ID, strconv.FormatFloat(p.Rubric, 'g', -1, 64), p.Grade[1:], truncateText(p.Reason, 300)
	}
	return c.staffRender("staff_item", g.Q.ID+": "+g.Q.Topic, g)
}

// staffGrade records a grade: rubric level, grade E0 to E2, the passage
// relied on and a one-line reason. A grade that changes any buyer's band is
// shown on a summary screen and must be confirmed a second time. Grades and
// reasons are audit-logged.
func (s *Server) staffGrade(c *Call) error {
	if err := s.staffPost(c); err != nil {
		return err
	}
	id := c.R.PathValue("id")
	g, err := s.loadGradeItem(c, id)
	if err != nil {
		return err
	}
	f := c.R.PostFormValue
	analyst := s.Analysts[c.staff.Email]
	switch f("action") {
	case "confirm", "decline", "reviewed", "assess", "approve", "return":
		if analyst {
			return &userError{http.StatusForbidden, "A signer decides this; you grade the queue."}
		}
	}
	switch f("action") {
	case "confirm", "decline", "reviewed":
		return s.staffDecide(c, g, f("action"))
	case "assess":
		return s.staffAssess(c, g)
	case "approve", "return":
		return s.staffHeld(c, g, f("action"))
	case "reject_proposal":
		p := g.proposal(f("proposal"))
		if p == nil {
			return Bad("That proposal has been decided already.")
		}
		if _, err := s.Grader.ExecContext(c.R.Context(), `UPDATE pqr.agent_proposal SET state = 'rejected', decided_by = $2, decided_at = now()
			WHERE id = $1 AND state = 'proposed'`, p.ID, c.staff.Email); err != nil {
			return err
		}
		return c.redirect("/staff/items/"+g.ID, "Proposal rejected.")
	}
	if g.State != "queued" {
		return Bad("This item has been graded already.")
	}
	if g.Verified() {
		return Bad("A verified grade is confirmed or declined, not graded by hand.")
	}
	if g.Held != nil {
		return Bad("An analyst's grade of this item waits for a signer, who approves it or returns it.")
	}
	g.Rubric, g.Grade, g.Passage, g.Reason = f("rubric"), f("grade"), strings.TrimSpace(f("passage")), strings.TrimSpace(f("reason"))
	rubric, err1 := strconv.ParseFloat(g.Rubric, 64)
	grade, err2 := strconv.Atoi(g.Grade)
	if err1 != nil || (rubric != 0 && rubric != 0.5 && rubric != 1) || err2 != nil || grade < 0 || grade > 2 {
		return Bad("Choose a rubric level and a grade from E0 to E2.")
	}
	if g.Reason == "" || len(g.Reason) > 300 || (grade > 0 && g.Passage == "") || len(g.Passage) > 200 {
		return Bad("Give the passage relied on (page and line) and a one-line reason.")
	}
	if s.Impact != nil && (analyst || f("confirm") != "1") {
		changes, err := s.Impact(c.R.Context(), id, rubric, grade)
		if err != nil {
			return err
		}
		if len(changes) > 0 && analyst {
			// Stage 5: a signer approves every analyst's grade that moves a band.
			return s.hold(c, g, rubric, grade)
		}
		if len(changes) > 0 {
			g.Changes = changes
			if g.proposal(f("proposal")) != nil {
				g.From = f("proposal")
			}
			return c.staffRender("staff_confirm", "Confirm a band change", g)
		}
	}
	confirmed := f("confirm") == "1" && !analyst
	from := g.proposal(f("proposal"))
	tx, err := s.Grader.BeginTx(c.R.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(c.R.Context(), `SELECT set_config('app.actor', $1, true)`, c.actor()); err != nil {
		return err
	}
	if from != nil {
		// The proposal the signer started from: accepted as proposed, or edited.
		state := "edited"
		if from.Rubric == rubric && from.Grade == fmt.Sprintf("E%d", grade) {
			state = "accepted"
		}
		if _, err := tx.ExecContext(c.R.Context(), `UPDATE pqr.agent_proposal SET state = $2, decided_by = $3, decided_at = now()
			WHERE id = $1 AND state = 'proposed'`, from.ID, state, c.staff.Email); err != nil {
			return err
		}
		if _, err := tx.ExecContext(c.R.Context(), `UPDATE pqr.grade_queue SET proposal_id = $2 WHERE id = $1`, id, from.ID); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(c.R.Context(), `UPDATE pqr.grade_queue SET rubric = $2, grade = $3, passage = $4, reason = $5, graded_by = $6,
		graded_at = now(), state = 'graded', band_change_confirmed = $7 WHERE id = $1 AND state = 'queued'`,
		id, rubric, grade, g.Passage, g.Reason, c.staff.Email, confirmed)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Bad("This item has been graded already.")
	}
	who := "signer:"
	if analyst {
		who = "analyst:"
	}
	if _, err := tx.ExecContext(c.R.Context(), `INSERT INTO audit.log (tenant_id, supplier_id, actor, action, object, detail)
		VALUES ('00000000-0000-0000-0000-000000000000', $1, $2, 'grade', $3, $4)`, g.Supplier, who+c.staff.Email, "question:"+g.Q.ID,
		fmt.Sprintf("rubric %g, E%d, %s; %s; band change confirmed %v", rubric, grade, g.Passage, g.Reason, confirmed)); err != nil {
		return err
	}
	if analyst {
		if err := s.sample(c, tx, id); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// The supplier's ratings are recomputed for every buyer it released answers to.
	if _, err := jobq.Insert(c.R.Context(), s.DB, KindRescoreSupplier, g.Supplier+":"+id, map[string]string{"supplier": g.Supplier}, time.Time{}); err != nil {
		return err
	}
	return c.redirect("/staff/", "Graded "+g.Q.ID+".")
}

// hold keeps an analyst's grade that would move a band for a signer.
func (s *Server) hold(c *Call, g *gradeItem, rubric float64, grade int) error {
	tx, err := s.Grader.BeginTx(c.R.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	res, err := tx.ExecContext(c.R.Context(), `UPDATE pqr.grade_queue SET held_rubric = $2, held_grade = $3, held_passage = $4, held_reason = $5,
		held_by = $6, held_at = now() WHERE id = $1 AND state = 'queued' AND held_at IS NULL`, g.ID, rubric, grade, g.Passage, g.Reason, c.staff.Email)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Bad("This item has been graded already.")
	}
	if _, err := tx.ExecContext(c.R.Context(), `INSERT INTO audit.log (tenant_id, supplier_id, actor, action, object, detail)
		VALUES ('00000000-0000-0000-0000-000000000000', $1, $2, 'grade.hold', $3, $4)`, g.Supplier, "analyst:"+c.staff.Email, "question:"+g.Q.ID,
		fmt.Sprintf("rubric %g, E%d, %s; %s; moves a band: held for a signer", rubric, grade, g.Passage, g.Reason)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return c.redirect("/staff/", "Held for a signer: the grade would move a buyer's band.")
}

// staffHeld is a signer's decision on an analyst's held grade: approve it
// (the grade is the analyst's, the band change the signer's) or return it to
// be graded again, with a reason.
func (s *Server) staffHeld(c *Call, g *gradeItem, action string) error {
	if g.Held == nil {
		return Bad("No analyst's grade of this item is waiting.")
	}
	if g.Held.By == c.staff.Email {
		return Bad("Another signer decides your own held grade.")
	}
	reason := strings.TrimSpace(c.R.PostFormValue("reason"))
	if len(reason) > 300 || (action == "return" && reason == "") {
		return Bad("Give a one-line reason for returning it.")
	}
	tx, err := s.Grader.BeginTx(c.R.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(c.R.Context(), `SELECT set_config('app.actor', $1, true)`, c.actor()); err != nil {
		return err
	}
	var q string
	if action == "approve" {
		q = `UPDATE pqr.grade_queue SET rubric = held_rubric, grade = held_grade, passage = held_passage, reason = held_reason, graded_by = held_by,
			graded_at = now(), state = 'graded', band_change_confirmed = true, approved_by = $2, held_rubric = NULL, held_grade = NULL,
			held_passage = NULL, held_reason = NULL, held_by = NULL, held_at = NULL WHERE id = $1 AND state = 'queued' AND held_at IS NOT NULL`
	} else {
		q = `UPDATE pqr.grade_queue SET held_rubric = NULL, held_grade = NULL, held_passage = NULL, held_reason = NULL, held_by = NULL, held_at = NULL
			WHERE id = $1 AND state = 'queued' AND held_at IS NOT NULL AND $2 <> ''`
	}
	res, err := tx.ExecContext(c.R.Context(), q, g.ID, c.staff.Email)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Bad("Someone has decided it already.")
	}
	detail := fmt.Sprintf("%s's rubric %s, E%d", g.Held.By, g.Held.Rubric, g.Held.Grade)
	if reason != "" {
		detail += "; " + reason
	}
	if _, err := tx.ExecContext(c.R.Context(), `INSERT INTO audit.log (tenant_id, supplier_id, actor, action, object, detail)
		VALUES ('00000000-0000-0000-0000-000000000000', $1, $2, $3, $4, $5)`, g.Supplier, "signer:"+c.staff.Email, "grade."+action, "question:"+g.Q.ID, detail); err != nil {
		return err
	}
	if action == "approve" && s.Analysts[g.Held.By] {
		if err := s.sample(c, tx, g.ID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if action == "return" {
		return c.redirect("/staff/", "Returned: it is in the queue to be graded again.")
	}
	if _, err := jobq.Insert(c.R.Context(), s.DB, KindRescoreSupplier, g.Supplier+":"+g.ID, map[string]string{"supplier": g.Supplier}, time.Time{}); err != nil {
		return err
	}
	return c.redirect("/staff/", "Approved "+g.Q.ID+".")
}

// sample puts an analyst's grade in the double-graded sample if the keyed
// hash picks it (grading.Selected): a signer then grades it again, blind,
// in V3's view (run "double").
func (s *Server) sample(c *Call, tx *sql.Tx, id string) error {
	if len(s.SampleKey) == 0 || !grading.Selected(s.SampleKey, id, grading.Rate) {
		return nil
	}
	var added bool
	return tx.QueryRowContext(c.R.Context(), `SELECT pqr.double_grade_add($1)`, id).Scan(&added)
}

// analystBarred reports an analyst outside the queue.
func (s *Server) analystBarred(c *Call, rt Route) bool {
	if c.staff == nil || !s.Analysts[c.staff.Email] {
		return false
	}
	switch rt.Path {
	case "/staff/{$}", "/staff/items/{id}", "/staff/items/{id}/pages/{n}", "/staff/signout":
		return false
	}
	return true
}

func (s *Server) analystRefuse(w http.ResponseWriter, r *http.Request, c *Call) {
	if r.Method == http.MethodGet {
		http.Redirect(w, r, "/staff/", http.StatusSeeOther)
		return
	}
	s.page(w, http.StatusForbidden, "error", c.view("Not allowed", "An analyst grades the queue; a signer does the rest."))
}

// staffDecide records the signer's decision on a verifier's or assessor's
// grade: confirm a proposal that moves a band, mark a sampled grade
// reviewed, or decline either, which sends the answer back to be graded by
// hand (pqr.grade_declined).
func (s *Server) staffDecide(c *Call, g *gradeItem, action string) error {
	if !g.Verified() {
		return Bad("Only a verified or assessed grade is confirmed or declined.")
	}
	reason := strings.TrimSpace(c.R.PostFormValue("reason"))
	if len(reason) > 300 || (action == "decline" && reason == "") {
		return Bad("Give a one-line reason for declining.")
	}
	tx, err := s.Grader.BeginTx(c.R.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var n int64
	var detail, done string
	switch action {
	case "confirm":
		res, err := tx.ExecContext(c.R.Context(), `UPDATE pqr.grade_queue SET state = 'graded', graded_by = $2, graded_at = now(),
			band_change_confirmed = true WHERE id = $1 AND state = 'queued' AND source <> 'signer'`, g.ID, c.staff.Email)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		detail, done = fmt.Sprintf("confirmed %s's E%d, rubric %g; band change confirmed", g.Verifier, g.Proposed.Int64, g.ProposedRubric.Float64), "Confirmed "+g.Q.ID+"."
	case "reviewed":
		res, err := tx.ExecContext(c.R.Context(), `UPDATE pqr.grade_queue SET reviewed_by = $2, reviewed_at = now()
			WHERE id = $1 AND state = 'graded' AND review_sample AND reviewed_at IS NULL`, g.ID, c.staff.Email)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		detail, done = fmt.Sprintf("sampled %s grade reviewed: stands", g.Verifier), "Reviewed "+g.Q.ID+"."
	case "decline":
		var next sql.NullString
		if err := tx.QueryRowContext(c.R.Context(), `SELECT pqr.grade_declined($1, $2, $3)::text`, g.ID, c.staff.Email, reason).Scan(&next); err != nil {
			return err
		}
		var st string
		if err := tx.QueryRowContext(c.R.Context(), `SELECT state FROM pqr.grade_queue WHERE id = $1`, g.ID).Scan(&st); err != nil {
			return err
		}
		if st == "superseded" {
			n = 1
		}
		detail, done = fmt.Sprintf("declined %s's E%d: %s", g.Verifier, g.Proposed.Int64, reason), "Declined; "+g.Q.ID+" is back in the queue to grade by hand."
	}
	if n == 0 {
		return Bad("This item has been decided already.")
	}
	if _, err := tx.ExecContext(c.R.Context(), `INSERT INTO audit.log (tenant_id, supplier_id, actor, action, object, detail)
		VALUES ('00000000-0000-0000-0000-000000000000', $1, $2, $3, $4, $5)`, g.Supplier, "signer:"+c.staff.Email, "grade."+action, "question:"+g.Q.ID, detail); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if _, err := jobq.Insert(c.R.Context(), s.DB, KindRescoreSupplier, g.Supplier+":"+g.ID+":"+action, map[string]string{"supplier": g.Supplier}, time.Time{}); err != nil {
		return err
	}
	return c.redirect("/staff/", done)
}

// staffAssess records an independent PQCMM assessment of X2 as E4, after
// checking what the signer read from the report against the model's
// conditions (verify/pqcmm). A report that fails them is graded by hand.
func (s *Server) staffAssess(c *Call, g *gradeItem) error {
	if g.Q.ID != "X2" || g.State != "queued" || g.Verified() {
		return Bad("An assessment is recorded on a queued X2 item only.")
	}
	f := func(k string) string { return strings.TrimSpace(c.R.PostFormValue(k)) }
	level, err := strconv.Atoi(f("level"))
	if err != nil {
		level = -1
	}
	date, _ := time.Parse("2006-01-02", f("date"))
	rep := pqcmm.Report{Assessor: f("assessor"), Independent: f("independent") == "1", Date: date, Scope: f("scope"),
		Product: f("product"), Exclusions: f("exclusions") == "1", Level: level, CertificateOnly: f("certificate_only") == "1",
		Certificate: f("certificate")}
	if len(rep.Assessor) > 200 || len(rep.Scope) > 500 || len(rep.Product) > 200 || len(rep.Certificate) > 100 {
		return Bad("A field is too long.")
	}
	res := pqcmm.Check(rep, s.now())
	if !res.E4 {
		g.Assessment = &res
		return c.staffRender("staff_item", g.Q.ID+": "+g.Q.Topic, g)
	}
	all := append(res.Findings, pqcmm.Finding{Kind: "info", Detail: fmt.Sprintf("independent report by %s, dated %s; scope: %s; certificate %s",
		rep.Assessor, rep.Date.Format("2006-01-02"), rep.Scope, rep.Certificate)})
	findings, err := json.Marshal(all)
	if err != nil {
		return err
	}
	tx, err := s.Grader.BeginTx(c.R.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var ok bool
	reason := fmt.Sprintf("PQCMM level %d (%s), %s, %s; scope: %s", rep.Level, pqcmm.Levels[rep.Level], rep.Assessor, rep.Date.Format("2 January 2006"), rep.Scope)
	if err := tx.QueryRowContext(c.R.Context(), `SELECT pqr.grade_assessed($1, $2, 1, $3, $4, $5, $6)`, g.ID, rep.Assessor, truncateText(reason, 300),
		c.staff.Email, rep.Level, findings).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return Bad("This item has been graded already.")
	}
	if _, err := tx.ExecContext(c.R.Context(), `INSERT INTO audit.log (tenant_id, supplier_id, actor, action, object, detail)
		VALUES ('00000000-0000-0000-0000-000000000000', $1, $2, 'grade.assessed', $3, $4)`, g.Supplier, "signer:"+c.staff.Email, "question:X2", reason); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if _, err := jobq.Insert(c.R.Context(), s.DB, KindRescoreSupplier, g.Supplier+":"+g.ID, map[string]string{"supplier": g.Supplier}, time.Time{}); err != nil {
		return err
	}
	return c.redirect("/staff/", "Recorded X2 as E4: "+rep.Assessor+".")
}

// truncateText shortens s to n bytes without splitting a character.
func truncateText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// KindRescoreSupplier recomputes a supplier's ratings (ratings package).
const KindRescoreSupplier = "rescore_supplier"

func (s *Server) staffPage(c *Call) error {
	g, err := s.loadGradeItem(c, c.R.PathValue("id"))
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(c.R.PathValue("n"))
	if err != nil || n < 1 || n > len(g.Pages) || g.ArtefactID == "" || s.Pages == nil {
		return ErrNotFound
	}
	return servePage(c, s.Pages, g.ArtefactID, n)
}

type contradictionRow struct {
	ID, Question, Observed, Claimed, Supplier string
	At                                        time.Time
}

func (s *Server) contradictions(c *Call, extra string, args ...any) ([]contradictionRow, error) {
	rs, err := s.Grader.QueryContext(c.R.Context(), `SELECT x.id::text, x.question_id, x.observed, x.claimed, x.supplier_id::text, x.created_at
		FROM pqr.contradiction x WHERE x.resolved_at IS NULL `+extra+` ORDER BY x.created_at`, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []contradictionRow
	for rs.Next() {
		var r contradictionRow
		if err := rs.Scan(&r.ID, &r.Question, &r.Observed, &r.Claimed, &r.Supplier, &r.At); err != nil {
			return nil, err
		}
		r.Supplier = r.Supplier[:8]
		out = append(out, r)
	}
	return out, rs.Err()
}

func (s *Server) staffContradictions(c *Call) error {
	rows, err := s.contradictions(c, "")
	if err != nil {
		return err
	}
	return c.staffRender("staff_contradictions", "Contradictions", rows)
}

// staffResolve records C's resolution of a contradiction: the observation
// stands (the claim stays at zero until a dispute changes it), or the claim
// is upheld (the observation was wrong or out of date).
func (s *Server) staffResolve(c *Call) error {
	if err := s.staffPost(c); err != nil {
		return err
	}
	id, res := c.R.PathValue("id"), strings.TrimSpace(c.R.PostFormValue("resolution"))
	if !uuidLike(id) || res == "" || len(res) > 500 {
		return Bad("Say how it was resolved.")
	}
	tx, err := s.Grader.BeginTx(c.R.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var sup string
	if err := tx.QueryRowContext(c.R.Context(), `UPDATE pqr.contradiction SET resolved_at = now(), resolution = $2, resolved_by = $3
		WHERE id = $1 AND resolved_at IS NULL RETURNING supplier_id::text`, id, res, c.staff.Email).Scan(&sup); err != nil {
		return err
	}
	if _, err := tx.ExecContext(c.R.Context(), `INSERT INTO audit.log (tenant_id, supplier_id, actor, action, object, detail)
		VALUES ('00000000-0000-0000-0000-000000000000', $1, $2, 'contradiction.resolve', $3, $4)`, sup, "signer:"+c.staff.Email, "contradiction:"+id, res); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if _, err := jobq.Insert(c.R.Context(), s.DB, KindRescoreSupplier, sup+":"+id, map[string]string{"supplier": sup}, time.Time{}); err != nil {
		return err
	}
	return c.redirect("/staff/contradictions", "Resolved.")
}
