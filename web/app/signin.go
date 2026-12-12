package app

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Sign-in (Stage 3 plan, "Sign-in"): an email link of 32 random bytes,
// stored as SHA-256, single use, valid 15 minutes, bound to the browser that
// asked for it. Opening the link shows a button; the POST signs in, so a
// mail scanner that fetches links cannot use one up.
func (s *Server) signinRoutes() []Route {
	return []Route{
		{"GET", "/app/{$}", AnyUser, "", s.home},
		{"GET", "/app/signin", Public, "", s.signinForm},
		{"POST", "/app/signin", Public, "", s.signinRequest},
		{"GET", "/app/signin/{token}", Public, "", s.signinConfirm},
		{"POST", "/app/signin/{token}", Public, "", s.signinConsume},
		{"POST", "/app/signout", AnyUser, "", s.signout},
		{"GET", "/app/switch", AnyUser, "", s.switchForm},
		{"POST", "/app/switch", AnyUser, "", s.switchTo},
		{"GET", "/portal/start/{token}", Public, "", s.campaignLanding},
		{"POST", "/portal/start/{token}", Public, "", s.campaignSignin},
	}
}

func (s *Server) home(c *Call) error {
	if c.P.Role == tenancy.Supplier {
		return c.redirect("/portal/", "")
	}
	if on, err := s.flag(c, "ratings"); err == nil && on {
		return c.redirect("/app/triage", "")
	}
	return c.redirect("/app/suppliers", "")
}

func (s *Server) signinForm(c *Call) error {
	s.browser(c)
	// Stage 5: an organisation lives in one region; a stack cannot tell from
	// an email which, so the page names the others.
	var others []map[string]string
	for _, r := range s.Region.Regions() {
		if r != s.regionLocal() {
			others = append(others, map[string]string{"Name": regionName[r], "URL": s.Region.URLs[r]})
		}
	}
	return c.render("signin", "Sign in", map[string]any{"Next": safeNext(c.R.URL.Query().Get("next")), "SSO": s.SSO != nil, "Others": others})
}

func safeNext(n string) string {
	if strings.HasPrefix(n, "/app/") || strings.HasPrefix(n, "/portal/") {
		if !strings.Contains(n, "//") && !strings.ContainsAny(n, "\\\r\n") {
			return n
		}
	}
	return ""
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// requestLink asks the database for a link and mails it if the address is
// known. The caller shows the same page either way.
func (s *Server) requestLink(c *Call, email, user, purpose string) error {
	now := s.now()
	if !s.limiter.allow("ip:"+clientIP(c.R), 10, time.Minute, now) || !s.limiter.allow("email:"+email, 5, time.Hour, now) {
		return &userError{http.StatusTooManyRequests, "Too many sign-in requests. Wait a few minutes and try again."}
	}
	tok, raw := randomToken()
	browser := s.browser(c)
	var ok bool
	var userArg any
	if user != "" {
		userArg = user
	}
	if err := s.DB.QueryRowContext(c.R.Context(), `SELECT pqr.signin_request($1, $2, $3, $4)`,
		email, hash(raw), hash([]byte(browser)), userArg).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		s.Log.Info("sign-in requested for an unknown address")
		return nil
	}
	link := s.Cfg.BaseURL + "/app/signin/" + tok
	_, err := s.Mail.Send(c.R.Context(), email, report.Email{
		Subject: "Your sign-in link",
		Text: fmt.Sprintf(`Use this link to sign in%s. It works once, for 15 minutes, in the browser you asked from:

%s

If you did not ask to sign in, you can ignore this email.
`, purpose, link),
	}, map[string]string{"kind": "signin"})
	return err
}

func (s *Server) signinRequest(c *Call) error {
	email := strings.ToLower(strings.TrimSpace(c.R.PostFormValue("email")))
	if len(email) > 254 || !strings.Contains(email, "@") || strings.ContainsAny(email, " \r\n<>") {
		return Bad("Enter your work email address.")
	}
	if err := s.requestLink(c, email, "", ""); err != nil {
		return err
	}
	return c.render("signin_sent", "Check your email", map[string]string{"Email": email})
}

func (s *Server) signinConfirm(c *Call) error {
	return c.render("signin_confirm", "Sign in", map[string]string{"Token": c.R.PathValue("token")})
}

func (s *Server) signinConsume(c *Call) error {
	raw, err := base64.RawURLEncoding.DecodeString(c.R.PathValue("token"))
	if err != nil || len(raw) != 32 {
		return Bad("This sign-in link is not valid. Ask for a new one.")
	}
	sessTok, sessRaw := randomToken()
	var uid sql.NullString
	if err := s.DB.QueryRowContext(c.R.Context(), `SELECT pqr.signin_consume($1, $2, $3)::text`,
		hash(raw), hash([]byte(s.browser(c))), hash(sessRaw)).Scan(&uid); err != nil {
		return err
	}
	if !uid.Valid {
		return Bad("This sign-in link has been used, has expired, or was opened in a different browser from the one that asked for it. Ask for a new one.")
	}
	s.setSession(c.W, sessTok)
	if !s.principal(c, hash(sessRaw)) {
		return errors.New("a new session did not load")
	}
	_ = c.Tx(func(tx *sql.Tx) error { return tenancy.Audit(c.R.Context(), tx, c.P, "signin", "user:"+c.P.User, "") })
	if c.P.Role == tenancy.Supplier {
		return c.redirect("/portal/", "")
	}
	return c.redirect("/app/", "")
}

func (s *Server) signout(c *Call) error {
	if _, err := s.DB.ExecContext(c.R.Context(), `SELECT pqr.session_revoke($1)`, c.session); err != nil {
		return err
	}
	http.SetCookie(c.W, &http.Cookie{Name: s.cookie("session"), Value: "", Path: "/", MaxAge: -1, Secure: !s.Cfg.Insecure, HttpOnly: true})
	return c.redirect("/app/signin", "You have signed out.")
}

type membership struct {
	ID, Role, Org string
	Supplier      bool
	Current       bool
}

func (s *Server) switchForm(c *Call) error {
	rows, err := s.DB.QueryContext(c.R.Context(), `SELECT user_id::text, role, coalesce(org_name, ''), is_supplier FROM pqr.session_memberships($1)`, c.session)
	if err != nil {
		return err
	}
	defer rows.Close()
	var ms []membership
	for rows.Next() {
		var m membership
		if err := rows.Scan(&m.ID, &m.Role, &m.Org, &m.Supplier); err != nil {
			return err
		}
		m.Current = m.ID == c.P.User
		ms = append(ms, m)
	}
	return c.render("switch", "Switch organisation", ms)
}

func (s *Server) switchTo(c *Call) error {
	var ok bool
	if err := s.DB.QueryRowContext(c.R.Context(), `SELECT pqr.session_switch($1, $2)`, c.session, c.R.PostFormValue("user")).Scan(&ok); err != nil {
		return Bad("That is not one of your memberships.")
	}
	if !ok {
		return Bad("That is not one of your memberships.")
	}
	return c.redirect("/app/", "")
}

// ---------------------------------------------------------------- campaign links

type landing struct {
	Token, Supplier, From, Email string
	Due                          time.Time
}

func (s *Server) landing(c *Call) (string, *landing, string, error) {
	id, ok := campaignFromToken(s.Cfg.TokenKey, c.R.PathValue("token"))
	if !ok {
		return "", nil, "", ErrNotFound
	}
	l := &landing{Token: c.R.PathValue("token")}
	var user sql.NullString
	err := s.DB.QueryRowContext(c.R.Context(), `SELECT contact_email, contact_user::text, supplier_name, from_name, due_at FROM pqr.campaign_landing($1)`, id).
		Scan(&l.Email, &user, &l.Supplier, &l.From, &l.Due)
	if err != nil {
		return "", nil, "", ErrNotFound
	}
	return id, l, user.String, nil
}

func (s *Server) campaignLanding(c *Call) error {
	_, l, _, err := s.landing(c)
	if err != nil {
		return err
	}
	s.browser(c)
	return c.render("campaign_landing", "Evidence request", l)
}

func (s *Server) campaignSignin(c *Call) error {
	_, l, user, err := s.landing(c)
	if err != nil {
		return err
	}
	if err := s.requestLink(c, l.Email, user, " to answer "+l.From+"'s request"); err != nil {
		return err
	}
	return c.render("signin_sent", "Check your email", map[string]string{"Email": l.Email})
}

var regionName = map[string]string{"us": "the United States", "eu": "the European Union"}

func (s *Server) regionLocal() string {
	if s.Region.Local == "" {
		return "us"
	}
	return s.Region.Local
}
