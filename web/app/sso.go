package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/discovery/normalise"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// SSO is single sign-on through a broker (Stage 4 plan, "Single sign-on and
// WebAuthn"), WorkOS by default. Each connection belongs to one tenant;
// users are provisioned on first sign-in with the role their group claim
// names; sign-in from an email domain the tenant has not verified is
// refused. Leaving the broker means re-pointing the connections: tenants
// keep their identity provider's settings.
type SSO struct {
	ClientID string
	Secret   string
	API      string // https://api.workos.com
	Client   *http.Client
	// LookupTXT reads a domain's TXT records, for domain verification.
	LookupTXT func(ctx context.Context, name string) ([]string, error)
}

func (o *SSO) api() string {
	if o.API != "" {
		return strings.TrimSuffix(o.API, "/")
	}
	return "https://api.workos.com"
}

func (o *SSO) client() *http.Client {
	if o.Client != nil {
		return o.Client
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (s *Server) ssoRoutes() []Route {
	return []Route{
		{"POST", "/app/sso", Public, "", s.ssoStart},
		{"GET", "/app/sso/callback", Public, "", s.ssoCallback},
		{"GET", "/app/settings/sso", OwnerOnly, "sso", s.ssoSettings},
		{"POST", "/app/settings/sso/domains", OwnerOnly, "sso", s.ssoDomainAdd},
		{"POST", "/app/settings/sso/domains/verify", OwnerOnly, "sso", s.ssoDomainVerify},
	}
}

// Profile is what the broker says about the person.
type Profile struct {
	ID           string   `json:"id"`
	Email        string   `json:"email"`
	FirstName    string   `json:"first_name"`
	LastName     string   `json:"last_name"`
	Connection   string   `json:"connection_id"`
	Organization string   `json:"organization_id"`
	Groups       []string `json:"groups"`
}

// AuthorizeURL is where a browser goes to sign in through a connection.
func (o *SSO) AuthorizeURL(redirect, connection, state string) string {
	q := url.Values{"client_id": {o.ClientID}, "redirect_uri": {redirect}, "response_type": {"code"}, "connection": {connection}, "state": {state}}
	return o.api() + "/sso/authorize?" + q.Encode()
}

// Exchange trades the code for the person's profile.
func (o *SSO) Exchange(ctx context.Context, code string) (*Profile, error) {
	body, _ := json.Marshal(map[string]string{"client_id": o.ClientID, "client_secret": o.Secret, "grant_type": "authorization_code", "code": code})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.api()+"/sso/token", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := o.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sso: token exchange: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Profile Profile `json:"profile"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	if out.Profile.Email == "" || out.Profile.Connection == "" || out.Profile.Organization == "" {
		return nil, errors.New("sso: the profile lacks an email, a connection or an organization")
	}
	return &out.Profile, nil
}

// The state travels in a cookie bound by our key: the random value the
// broker echoes, the connection we sent the browser to, and an expiry.
func (s *Server) ssoState(state, connection string, exp int64) string {
	v := state + "|" + connection + "|" + strconv.FormatInt(exp, 10)
	return base64.RawURLEncoding.EncodeToString([]byte(v)) + "." + s.mac("sso:"+v)
}

func (s *Server) ssoStart(c *Call) error {
	if s.SSO == nil {
		return ErrNotFound
	}
	email := strings.ToLower(strings.TrimSpace(c.R.PostFormValue("email")))
	_, dom, ok := strings.Cut(email, "@")
	if !ok || dom == "" || len(email) > 254 {
		return Bad("Give your work email address.")
	}
	var conn, org string
	err := tenancy.Tx(c.R.Context(), s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT connection_id, organization_id FROM pqr.sso_for_domain($1)`, dom).Scan(&conn, &org)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Bad("Your organisation has not set up single sign-on with us. Use the email link instead.")
	}
	if err != nil {
		return err
	}
	state, _ := randomToken()
	exp := s.now().Add(10 * time.Minute).Unix()
	http.SetCookie(c.W, &http.Cookie{Name: s.cookie("sso"), Value: s.ssoState(state, conn, exp), Path: "/app/sso/", HttpOnly: true,
		Secure: !s.Cfg.Insecure, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	http.Redirect(c.W, c.R, s.SSO.AuthorizeURL(strings.TrimSuffix(s.Cfg.BaseURL, "/")+"/app/sso/callback", conn, state), http.StatusSeeOther)
	return nil
}

func (s *Server) ssoCallback(c *Call) error {
	if s.SSO == nil {
		return ErrNotFound
	}
	q := c.R.URL.Query()
	ck, err := c.R.Cookie(s.cookie("sso"))
	refuse := Bad("The sign-in did not complete or has expired. Start again from the sign-in page.")
	if err != nil || q.Get("code") == "" {
		return refuse
	}
	enc, mac, _ := strings.Cut(ck.Value, ".")
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || !hmac.Equal([]byte(mac), []byte(s.mac("sso:"+string(raw)))) {
		return refuse
	}
	parts := strings.Split(string(raw), "|")
	exp, _ := strconv.ParseInt(parts[len(parts)-1], 10, 64)
	if len(parts) != 3 || !hmac.Equal([]byte(parts[0]), []byte(q.Get("state"))) || s.now().Unix() > exp {
		return refuse
	}
	http.SetCookie(c.W, &http.Cookie{Name: s.cookie("sso"), Value: "", Path: "/app/sso/", MaxAge: -1, Secure: !s.Cfg.Insecure, HttpOnly: true})
	p, err := s.SSO.Exchange(c.R.Context(), q.Get("code"))
	if err != nil {
		s.Log.Warn("sso exchange", "err", err)
		return refuse
	}
	if p.Connection != parts[1] {
		return refuse
	}
	sessTok, sessRaw := randomToken()
	name := strings.TrimSpace(p.FirstName + " " + p.LastName)
	if len(name) > 200 {
		name = name[:200]
	}
	var uid sql.NullString
	err = tenancy.Tx(c.R.Context(), s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		err := tx.QueryRow(`SELECT user_id::text FROM pqr.sso_provision($1, $2, $3, $4, $5, $6)`, p.Connection, p.Organization,
			strings.ToLower(p.Email), name, pq.StringArray(p.Groups), hash(sessRaw)).Scan(&uid)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return err
	}
	if !uid.Valid {
		return Bad("Single sign-on cannot sign you in: your email domain is not one your organisation has verified with us, or your organisation's directory has not given you access. Ask your owner.")
	}
	s.setSession(c.W, sessTok)
	if !s.principal(c, hash(sessRaw)) {
		return errors.New("a new session did not load")
	}
	_ = c.Tx(func(tx *sql.Tx) error {
		return tenancy.Audit(c.R.Context(), tx, c.P, "signin.sso", "user:"+c.P.User, p.Connection)
	})
	if c.P.Role == tenancy.Owner && s.RequirePasskeys {
		return c.redirect("/app/passkeys", "Signed in. As an owner, verify with a passkey (or add one) before changing settings.")
	}
	return c.redirect("/app/", "")
}

// ---------------------------------------------------------------- the owner's settings

type ssoConnRow struct {
	ID, Organization, DefaultRole string
	Groups                        string
	Disabled                      sql.NullTime
}

type ssoDomainRow struct {
	Domain, Token string
	Added         time.Time
	Verified      sql.NullTime
}

type ssoPage struct {
	Connections []ssoConnRow
	Domains     []ssoDomainRow
}

// VerifyName is where a domain's verification token goes.
func VerifyName(domain string) string { return "_pqr-verify." + domain }

func (s *Server) ssoSettings(c *Call) error {
	var p ssoPage
	err := c.Tx(func(tx *sql.Tx) error {
		rs, err := tx.Query(`SELECT id, organization_id, default_role, role_groups::text, disabled_at FROM pqr.sso_connection WHERE tenant_id = $1 ORDER BY created_at`, c.P.Tenant)
		if err != nil {
			return err
		}
		for rs.Next() {
			var r ssoConnRow
			if err := rs.Scan(&r.ID, &r.Organization, &r.DefaultRole, &r.Groups, &r.Disabled); err != nil {
				rs.Close()
				return err
			}
			p.Connections = append(p.Connections, r)
		}
		rs.Close()
		rs, err = tx.Query(`SELECT domain, token, added_at, verified_at FROM pqr.tenant_domain WHERE tenant_id = $1 ORDER BY domain`, c.P.Tenant)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var r ssoDomainRow
			if err := rs.Scan(&r.Domain, &r.Token, &r.Added, &r.Verified); err != nil {
				return err
			}
			p.Domains = append(p.Domains, r)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	return c.render("sso_settings", "Single sign-on", p)
}

func (s *Server) ssoDomainAdd(c *Call) error {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.R.PostFormValue("domain"))), ".")
	if reg, err := normalise.PSL(d); err != nil || reg != d {
		return Bad("Give your organisation's registrable email domain, such as example.com.")
	}
	tok, _ := randomToken()
	err := c.Tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO pqr.tenant_domain (tenant_id, domain, token, added_by) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
			c.P.Tenant, d, "pqr-verify="+tok, c.P.User); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "sso.domain.add", "domain:"+d, "")
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/settings/sso", "Domain added. Publish its TXT record, then verify it.")
}

func (s *Server) ssoDomainVerify(c *Call) error {
	d := strings.ToLower(strings.TrimSpace(c.R.PostFormValue("domain")))
	if s.SSO == nil || s.SSO.LookupTXT == nil {
		return Bad("Domain verification is not available just now.")
	}
	var token string
	err := c.Tx(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT token FROM pqr.tenant_domain WHERE tenant_id = $1 AND domain = $2 AND verified_at IS NULL`, c.P.Tenant, d).Scan(&token)
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(c.R.Context(), 10*time.Second)
	defer cancel()
	txts, err := s.SSO.LookupTXT(ctx, VerifyName(d))
	var dnsErr *net.DNSError
	if err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
		return Bad("We could not read the TXT records of %s just now. Try again in a few minutes.", VerifyName(d))
	}
	found := false
	for _, t := range txts {
		if strings.TrimSpace(t) == token {
			found = true
		}
	}
	if !found {
		return Bad("No TXT record at %s holds %s yet. DNS changes can take a while to appear.", VerifyName(d), token)
	}
	err = tenancy.Tx(c.R.Context(), s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE pqr.tenant_domain SET verified_at = now() WHERE tenant_id = $1 AND domain = $2 AND verified_at IS NULL`, c.P.Tenant, d)
		return err
	})
	var pe *pq.Error
	if errors.As(err, &pe) && pe.Code == "23505" {
		return Bad("Another organisation has already verified %s.", d)
	}
	if err != nil {
		return err
	}
	_ = c.Tx(func(tx *sql.Tx) error {
		return tenancy.Audit(c.R.Context(), tx, c.P, "sso.domain.verify", "domain:"+d, "")
	})
	return c.redirect("/app/settings/sso", "Domain verified. People with addresses at "+d+" may now sign in through your connection.")
}
