package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

// The seeded world behind the route suite (U-02) and the end-to-end test
// (U-04): two buyers, Alpha Bank and Beta Insurer; Acmepay monitored by
// Alpha only, Ledgerline by Beta only, and Xmail by both. Every seeded value
// that a page could show carries a distinct marker, and each marker records
// which principals may see it.

const (
	gA  = "A"     // Alpha's owner, analyst and viewer
	gB  = "B"     // Beta's owner and viewer
	gSA = "sa"    // Acmepay's contact
	gSB = "sb"    // Ledgerline's contact
	gSX = "sx"    // Xmail's contacts
	gSt = "staff" // the signer
)

type principal struct {
	name  string
	group string // gA, gB, gSA, gSB, gSX, gSt, or "" for nobody signed in
	user  string // app_user id
	email string
}

type world struct {
	t       *testing.T
	su      *sql.DB
	app     *sql.DB
	grader  *sql.DB
	s       *Server
	h       http.Handler
	mail    *fakeMail
	ids     map[string]string
	markers map[string][]string // marker text -> groups that may see it
	people  []principal
	tenant  map[string]string // group -> tenant id
	sup     map[string]string // group -> supplier id
}

type fakeMail struct {
	mu   sync.Mutex
	sent []sentMail
}

type sentMail struct {
	To   string
	E    report.Email
	Tags map[string]string
}

func (m *fakeMail) Send(_ context.Context, to string, e report.Email, tags map[string]string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentMail{to, e, tags})
	return fmt.Sprintf("msg-%d", len(m.sent)), nil
}

func (m *fakeMail) last(t *testing.T, to string) sentMail {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.sent) - 1; i >= 0; i-- {
		if m.sent[i].To == to {
			return m.sent[i]
		}
	}
	t.Fatalf("no mail to %s", to)
	return sentMail{}
}

type fakeUploads struct{}

func (fakeUploads) PresignPost(_ context.Context, p awsapi.PostPolicy) (awsapi.PostForm, error) {
	return awsapi.PostForm{URL: "https://quarantine.test/", Fields: map[string]string{"key": p.Key, "success_action_redirect": p.RedirectURL}}, nil
}

// fakePages serves any key; a handler that asks for a page it should not
// would show the key, which carries the artefact and supplier ids.
type fakePages struct{}

func (fakePages) Get(_ context.Context, key string) ([]byte, error) {
	return []byte("PAGE " + key), nil
}

const (
	baseURL     = "http://pqr.test"
	signerEmail = "signer@rating.example"
)

func newWorld(t *testing.T) *world {
	t.Helper()
	su := storetest.New(t)
	app, grader := storetest.Roles(t, su)
	w := &world{t: t, su: su, app: app, grader: grader, mail: &fakeMail{}, ids: map[string]string{}, markers: map[string][]string{},
		tenant: map[string]string{}, sup: map[string]string{}}
	id := func(name string) string {
		var v string
		if err := su.QueryRow(`SELECT gen_random_uuid()::text`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		w.ids[name] = v
		return v
	}
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, q)
		}
	}
	// see records that a marker may be shown to these groups.
	see := func(marker string, groups ...string) { w.markers[marker] = groups }

	TA, TB := id("tA"), id("tB")
	w.tenant[gA], w.tenant[gB] = TA, TB
	SA, SB, SX := id("sA"), id("sB"), id("sX")
	w.sup[gSA], w.sup[gSB], w.sup[gSX] = SA, SB, SX
	x(`INSERT INTO pqr.tenant (id, name) VALUES ($1, 'Alpha Bank'), ($2, 'Beta Insurer')`, TA, TB)
	see(TA, gA, gSA, gSX)
	see("Alpha Bank", gA, gSA, gSX)
	see(TB, gB, gSB, gSX)
	see("Beta Insurer", gB, gSB, gSX)
	for _, tn := range []string{TA, TB} {
		for _, f := range []string{"import", "campaigns", "monitoring", "ratings", "evidence", "handshake", "exports", "api", "sso", "method10", "connector", "profiles", "dsync", "audit_export", "onprem"} {
			x(`INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) VALUES ($1, $2, true, 'test')`, tn, f)
		}
	}
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'Acmepay', 'acmepay.example'), ($2, 'Ledgerline', 'ledgerline.example'),
		($3, 'Xmail', 'xmail.example')`, SA, SB, SX)
	see(SA, gA, gSA, gSt)
	see("Acmepay", gA, gSA)
	see("acmepay.example", gA, gSA)
	see(SB, gB, gSB, gSt)
	see("Ledgerline", gB, gSB)
	see("ledgerline.example", gB, gSB)
	see(SX, gA, gB, gSX, gSt)
	x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier, label) VALUES ($1, $3, 1, ''), ($1, $5, 2, 'alpha-label-xmail'),
		($2, $4, 1, ''), ($2, $5, 3, 'beta-label-xmail')`, TA, TB, SA, SB, SX)
	see("alpha-label-xmail", gA)
	see("beta-label-xmail", gB)

	users := []struct{ key, email, tenant, supplier, role, group string }{
		{"uAo", "owner@alpha.example", TA, "", "owner", gA},
		{"uAa", "analyst@alpha.example", TA, "", "analyst", gA},
		{"uAv", "viewer@alpha.example", TA, "", "viewer", gA},
		{"uBo", "owner@beta.example", TB, "", "owner", gB},
		{"uBv", "viewer@beta.example", TB, "", "viewer", gB},
		{"uSA", "it@acmepay.example", "", SA, "supplier", gSA},
		{"uSB", "it@ledgerline.example", "", SB, "supplier", gSB},
		{"uSX", "it@xmail.example", "", SX, "supplier", gSX},
		{"uSX2", "cto@xmail.example", "", SX, "supplier", gSX},
	}
	for _, u := range users {
		x(`INSERT INTO pqr.app_user (id, email, tenant_id, supplier_id, role) VALUES ($1, $2, NULLIF($3, '')::uuid, NULLIF($4, '')::uuid, $5)`,
			id(u.key), u.email, u.tenant, u.supplier, u.role)
		see(w.ids[u.key], u.group)
		see(u.email, u.group)
		w.people = append(w.people, principal{name: u.key, group: u.group, user: w.ids[u.key], email: u.email})
	}
	// Xmail's contacts were each named in one buyer's campaign, so that buyer sees the address too.
	see("it@xmail.example", gSX, gA)
	see("cto@xmail.example", gSX, gB)
	see("it@acmepay.example", gSA, gA)
	see("it@ledgerline.example", gSB, gB)
	w.people = append(w.people, principal{name: "anon"}, principal{name: "signer", group: gSt, email: signerEmail})

	type ep struct{ key, sup, tenant, host string }
	for _, e := range []ep{
		{"eSA", SA, "", "api.acmepay.example"}, {"eSB", SB, "", "api.ledgerline.example"}, {"eSX", SX, "", "mx.xmail.example"},
		{"eSXa", SX, TA, "a-only.xmail.example"}, {"eSXb", SX, TB, "b-only.xmail.example"},
	} {
		src, attr := "discovered", "own"
		if e.tenant != "" {
			src, attr = "buyer", "declared"
		}
		x(`INSERT INTO pqr.endpoint (id, supplier_id, tenant_id, host, port, protocol, source, attribution) VALUES ($1, $2, NULLIF($3, '')::uuid, $4, 443, 'tls', $5, $6)`,
			id(e.key), e.sup, e.tenant, e.host, src, attr)
		x(`INSERT INTO pqr.target (host, port, protocol) VALUES ($1, 443, 'tls') ON CONFLICT DO NOTHING`, e.host)
	}
	see(w.ids["eSA"], gA)
	see("api.acmepay.example", gA, gSA)
	see(w.ids["eSB"], gB)
	see("api.ledgerline.example", gB, gSB)
	see(w.ids["eSX"], gA, gB)
	see("mx.xmail.example", gA, gB, gSX)
	see(w.ids["eSXa"], gA)
	see("a-only.xmail.example", gA)
	see(w.ids["eSXb"], gB)
	see("b-only.xmail.example", gB)
	x(`INSERT INTO pqr.observation_state (target_id, class, majority, observed_at)
		SELECT id, 'classical', '{"summary": "X25519, TLS 1.3"}', now() FROM pqr.target`)
	x(`INSERT INTO pqr.endpoint_exclusion (tenant_id, endpoint_id, reason, excluded_by) VALUES ($1, $2, 'alpha-excl-reason', $3),
		($4, $5, 'beta-excl-reason', $6)`, TA, w.ids["eSX"], w.ids["uAo"], TB, w.ids["eSX"], w.ids["uBo"])
	see("alpha-excl-reason", gA)
	see("beta-excl-reason", gB)
	x(`INSERT INTO pqr.data_flow VALUES ($1, $2, 63.25), ($3, $4, 67.75)`, TA, w.ids["eSXa"], TB, w.ids["eSXb"])
	see("63.25", gA) // above 59: never a timestamp's seconds
	see("67.75", gB)

	type camp struct{ key, tenant, sup, from, email, user string }
	for _, c := range []camp{
		{"cAX", TA, SX, "Alpha Bank", "it@xmail.example", "uSX"}, {"cAS", TA, SA, "Alpha Bank", "it@acmepay.example", "uSA"},
		{"cBX", TB, SX, "Beta Insurer", "cto@xmail.example", "uSX2"}, {"cBS", TB, SB, "Beta Insurer", "it@ledgerline.example", "uSB"},
	} {
		x(`INSERT INTO pqr.campaign (id, tenant_id, supplier_id, tier, from_name, contact_email, contact_user, send_at, due_at, created_by, sent_at, message_id)
			VALUES ($1, $2, $3, 1, $4, $5, $6, now() - interval '2 days', now() + interval '28 days', $7, now() - interval '2 days', 'm')`,
			id(c.key), c.tenant, c.sup, c.from, c.email, w.ids[c.user], w.ids["uAo"])
		for _, q := range []string{"L1", "T3", "A5"} {
			x(`INSERT INTO pqr.campaign_item VALUES ($1, $2, $3, $4)`, w.ids[c.key], c.tenant, c.sup, q)
		}
	}
	see(w.ids["cAX"], gA)
	see(w.ids["cAS"], gA)
	see(w.ids["cBX"], gB)
	see(w.ids["cBS"], gB)

	type art struct{ key, sup, name string }
	for _, a := range []art{
		{"fXa", SX, "xmail-for-alpha.pdf"}, {"fXb", SX, "xmail-for-beta.pdf"}, {"fXp", SX, "xmail-private.pdf"},
		{"fSA", SA, "acmepay-roadmap.pdf"}, {"fSB", SB, "ledgerline-roadmap.pdf"},
	} {
		x(`INSERT INTO pqr.artefact (id, supplier_id, filename, state, pages) VALUES ($1, $2, $3, 'converted', 2)`, id(a.key), a.sup, a.name)
	}
	see(w.ids["fXa"], gA, gSX)
	see("xmail-for-alpha.pdf", gA, gSX)
	see(w.ids["fXb"], gB, gSX)
	see("xmail-for-beta.pdf", gB, gSX)
	see(w.ids["fXp"], gSX)
	see("xmail-private.pdf", gSX)
	see(w.ids["fSA"], gA, gSA, gSt)
	see("acmepay-roadmap.pdf", gA, gSA, gSt)
	see(w.ids["fSB"], gB, gSB, gSt)
	see("ledgerline-roadmap.pdf", gB, gSB, gSt)

	type ans struct{ key, sup, q, body, status, art string }
	for _, a := range []ans{
		{"aXL1", SX, "L1", "XMAIL-ANSWER-L1", "submitted", ""}, {"aXT3", SX, "T3", "XMAIL-DRAFT-T3", "draft", ""},
		{"aSA", SA, "L1", "ACMEPAY-ANSWER-L1", "submitted", "fSA"}, {"aSB", SB, "L1", "LEDGERLINE-ANSWER-L1", "submitted", "fSB"},
	} {
		x(`INSERT INTO pqr.answer (id, supplier_id, question_id, body, status, artefact_id, submitted_at) VALUES ($1, $2, $3, $4, $5, NULLIF($6, '')::uuid, now())`,
			id(a.key), a.sup, a.q, a.body, a.status, w.ids[a.art])
	}
	see("XMAIL-ANSWER-L1", gA, gB, gSX, gSt)
	see("XMAIL-DRAFT-T3", gSX)
	see("ACMEPAY-ANSWER-L1", gA, gSA, gSt)
	see("LEDGERLINE-ANSWER-L1", gB, gSB, gSt)
	x(`INSERT INTO pqr.contradiction (id, supplier_id, answer_id, question_id, observed, claimed) VALUES ($1, $2, $3, 'L1', 'OBSERVED-X25519', 'XMAIL-CLAIM')`,
		id("xX"), SX, w.ids["aXL1"])
	see(w.ids["xX"], gSt)
	see("XMAIL-CLAIM", gSt, gSX, gA, gB)
	x(`INSERT INTO pqr.release_grant (id, supplier_id, tenant_id, artefact_id) VALUES ($1, $5, $6, NULL), ($2, $5, $7, NULL), ($3, $5, $6, $8), ($4, $5, $7, $9)`,
		id("gXA"), id("gXB"), id("gXAf"), id("gXBf"), SX, TA, TB, w.ids["fXa"], w.ids["fXb"])
	x(`INSERT INTO pqr.release_grant (id, supplier_id, tenant_id, artefact_id) VALUES ($1, $3, $4, NULL), ($2, $3, $4, $5)`, id("gSA"), id("gSAf"), SA, TA, w.ids["fSA"])
	x(`INSERT INTO pqr.release_grant (id, supplier_id, tenant_id, artefact_id) VALUES ($1, $3, $4, NULL), ($2, $3, $4, $5)`, id("gSB"), id("gSBf"), SB, TB, w.ids["fSB"])
	for _, g := range []string{"gXA", "gXB", "gXAf", "gXBf"} {
		see(w.ids[g], gSX)
	}
	see(w.ids["gSA"], gSA)
	see(w.ids["gSAf"], gSA)
	see(w.ids["gSB"], gSB)
	see(w.ids["gSBf"], gSB)
	x(`INSERT INTO pqr.grade_queue (id, supplier_id, answer_id, artefact_id, question_id) VALUES ($1, $3, $4, $5, 'L1'), ($2, $6, $7, NULL, 'L1')`,
		id("qSA"), id("qX"), SA, w.ids["aSA"], w.ids["fSA"], SX, w.ids["aXL1"])
	see(w.ids["qSA"], gSt)
	see(w.ids["qX"], gSt)

	type rat struct{ key, tenant, sup, reason string }
	for _, r := range []rat{
		{"rAX", TA, SX, "alpha-reason-xmail"}, {"rAS", TA, SA, "alpha-reason-acmepay"},
		{"rBX", TB, SX, "beta-reason-xmail"}, {"rBS", TB, SB, "beta-reason-ledgerline"},
	} {
		snap := "snap-" + r.key
		x(`INSERT INTO pqr.rating_snapshot (id, tenant_id, supplier_id, body, sha256) VALUES ($1, $2, $3, '{}', 'h')`, snap, r.tenant, r.sup)
		x(`INSERT INTO pqr.rating (id, tenant_id, supplier_id, score, lo, hi, band, coverage, covered, applicable, s, neff, bits,
			method, profile, profile_hash, snapshot, triage_class, triage_reason, priority, as_of, findings)
			VALUES ($1, $2, $3, 37.7, 32.1, 40.9, 'E', 0.87, 27, 31, '[]', 4.15, 'b', '0.9.0', 'cnsa-aligned@0.9.0', 'h', $4, 'T1', $5, 0.6, now(),
			'[{"code": "F-TEST", "ref": "`+r.reason+`-finding"}]')`, id(r.key), r.tenant, r.sup, snap, r.reason)
	}
	see("alpha-reason-xmail", gA)
	see("alpha-reason-xmail-finding", gA)
	see("alpha-reason-acmepay", gA)
	see("alpha-reason-acmepay-finding", gA)
	see("beta-reason-xmail", gB)
	see("beta-reason-xmail-finding", gB)
	see("beta-reason-ledgerline", gB)
	see("beta-reason-ledgerline-finding", gB)

	seedStage4(w, x, id, see)
	seedStage5(w, x, id, see)
	seedStage6(w, x, id, see)

	cfg := Config{BaseURL: baseURL, CSRFKey: []byte(strings.Repeat("c", 32)), TokenKey: []byte(strings.Repeat("t", 32)), Insecure: true,
		QuarantineBucket: "pqr-quarantine-test", QuarantineKey: "arn:aws:kms:us-east-1:000000000000:key/test"}
	s, err := New(cfg, app, slog.New(slog.NewTextHandler(testLog{t}, &slog.HandlerOptions{Level: slog.LevelError})))
	if err != nil {
		t.Fatal(err)
	}
	s.Grader, s.Mail, s.Uploads, s.Pages = grader, w.mail, fakeUploads{}, fakePages{}
	s.Staff = &StaffAuth{Issuer: "https://idp.test", ClientID: "pqr", Key: []byte(strings.Repeat("s", 32)), Insecure: true,
		Allowed: map[string]bool{signerEmail: true}, RedirectURL: baseURL + "/staff/callback"}
	stage4Server(w, s)
	stage6Server(w, s)
	w.s, w.h = s, s.Handler()
	return w
}

// testLog shows the server's errors in the test's output.
type testLog struct{ t *testing.T }

func (l testLog) Write(b []byte) (int, error) {
	l.t.Log(strings.TrimSpace(string(b)))
	return len(b), nil
}

// visible reports whether a group may see a marker.
func (w *world) visible(group, marker string) bool {
	for _, g := range w.markers[marker] {
		if g == group {
			return true
		}
	}
	return false
}

// client is one principal's browser: cookies and the CSRF token its forms carry.
type client struct {
	w       *world
	p       principal
	cookies []*http.Cookie
	csrf    string
}

// as signs a principal in: a fresh session (or, for the signer, a staff
// cookie), so that a signout or a role change in one request never makes
// the next one vacuous.
func (w *world) as(p principal) *client {
	c := &client{w: w, p: p}
	braw := make([]byte, 32)
	_, _ = rand.Read(braw)
	browser := base64.RawURLEncoding.EncodeToString(braw)
	c.cookies = append(c.cookies, &http.Cookie{Name: "pqr_browser", Value: browser})
	switch {
	case p.group == gSt:
		exp := time.Now().Add(time.Hour).Unix()
		b, _ := json.Marshal(staffSession{Email: p.email, Name: "Signer", Exp: exp})
		c.cookies = append(c.cookies, &http.Cookie{Name: "pqr_staff", Value: w.s.Staff.sign(base64.RawURLEncoding.EncodeToString(b))})
		c.csrf = w.s.staffCSRF(&Call{staff: &staffSession{Email: p.email, Exp: exp}})
	case p.user != "":
		raw := make([]byte, 32)
		_, _ = rand.Read(raw)
		h := sha256.Sum256(raw)
		// Sessions in the seeded world have proved a passkey (TestPasskeys starts without).
		if _, err := w.su.Exec(`INSERT INTO pqr.session (hash, email, user_id, passkey_at) VALUES ($1, $2, $3, now())`, h[:], p.email, p.user); err != nil {
			w.t.Fatal(err)
		}
		c.cookies = append(c.cookies, &http.Cookie{Name: "pqr_session", Value: base64.RawURLEncoding.EncodeToString(raw)})
		c.csrf = w.s.mac("session:" + base64.RawURLEncoding.EncodeToString(h[:]))
	default:
		c.csrf = w.s.mac("browser:" + browser)
	}
	return c
}

// signedIn takes the CSRF token of the session a sign-in just set.
func (c *client) signedIn() {
	for _, ck := range c.cookies {
		if ck.Name == "pqr_session" {
			raw, _ := base64.RawURLEncoding.DecodeString(ck.Value)
			h := sha256.Sum256(raw)
			c.csrf = c.w.s.mac("session:" + base64.RawURLEncoding.EncodeToString(h[:]))
		}
	}
}

type resp struct {
	code int
	body string
	loc  string
	hdr  http.Header
}

func (c *client) do(method, path string, form url.Values) resp {
	var body io.Reader
	if form != nil {
		if form.Get("csrf") == "" && !form.Has("nocsrf") {
			form.Set("csrf", c.csrf)
		}
		form.Del("nocsrf")
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, baseURL+path, body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, ck := range c.cookies {
		r.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	c.w.h.ServeHTTP(rec, r)
	// Keep cookies the server sets, as a browser would.
	for _, ck := range rec.Result().Cookies() {
		kept := false
		for i, old := range c.cookies {
			if old.Name == ck.Name {
				c.cookies[i], kept = ck, true
			}
		}
		if !kept {
			c.cookies = append(c.cookies, ck)
		}
	}
	return resp{code: rec.Code, body: rec.Body.String(), loc: rec.Header().Get("Location"), hdr: rec.Header()}
}

func (c *client) get(path string) resp { return c.do(http.MethodGet, path, nil) }

func (c *client) post(path string, form url.Values) resp {
	if form == nil {
		form = url.Values{}
	}
	return c.do(http.MethodPost, path, form)
}
