package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// fakeBroker answers the token exchange with a profile per code.
func fakeBroker(t *testing.T, profiles map[string]Profile) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		p, ok := profiles[in["code"]]
		if r.URL.Path != "/sso/token" || in["client_secret"] != "sk_test" || in["grant_type"] != "authorization_code" || !ok {
			http.Error(w, `{"error": "invalid_grant"}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "access_token": "x", "profile": p})
	}))
}

// Sign-in through a connection: provisioned on first sign-in with the
// role the groups name, only from a verified domain, only with the state
// this browser was given, only for the connection it was sent to.
func TestSSO(t *testing.T) {
	w := newWorld(t)
	broker := fakeBroker(t, map[string]Profile{
		"code-owner":  {Email: "Pat@alpha-sso-pqr.com", FirstName: "Pat", LastName: "Lee", Connection: "conn_ALPHA-SSO", Organization: "org_ALPHA-ORG", Groups: []string{"PQR Owners"}},
		"code-plain":  {Email: "sam@alpha-sso-pqr.com", Connection: "conn_ALPHA-SSO", Organization: "org_ALPHA-ORG", Groups: []string{"Staff"}},
		"code-domain": {Email: "eve@elsewhere-pqr.com", Connection: "conn_ALPHA-SSO", Organization: "org_ALPHA-ORG"},
		"code-conn":   {Email: "x@alpha-sso-pqr.com", Connection: "conn_BETA-SSO", Organization: "org_BETA-ORG"},
		"code-org":    {Email: "y@alpha-sso-pqr.com", Connection: "conn_ALPHA-SSO", Organization: "org_BETA-ORG"},
	})
	defer broker.Close()
	w.s.SSO.API = broker.URL
	start := func(email string) (*client, string) {
		t.Helper()
		c := w.as(principal{name: "anon"})
		c.get("/app/signin") // the browser cookie
		r := c.post("/app/sso", url.Values{"email": {email}})
		if r.code != http.StatusSeeOther {
			return c, ""
		}
		u, err := url.Parse(r.loc)
		if err != nil || u.Path != "/sso/authorize" || u.Query().Get("connection") != "conn_ALPHA-SSO" || u.Query().Get("client_id") != "client_test" ||
			u.Query().Get("redirect_uri") != baseURL+"/app/sso/callback" {
			t.Fatalf("authorize URL %s", r.loc)
		}
		return c, u.Query().Get("state")
	}
	must(t, w.as(principal{name: "anon"}).get("/app/signin"), http.StatusOK, "Sign in with single sign-on")
	c, _ := start("someone@beta-sso-pqr.com") // Beta has not verified its domain
	r := c.post("/app/sso", url.Values{"email": {"someone@beta-sso-pqr.com"}})
	must(t, r, http.StatusBadRequest, "not set up single sign-on")

	c, state := start("pat@alpha-sso-pqr.com")
	must(t, c.get("/app/sso/callback?code=code-owner&state=forged"), http.StatusBadRequest, "did not complete")
	r = c.get("/app/sso/callback?code=code-owner&state=" + url.QueryEscape(state))
	must(t, r, http.StatusSeeOther)
	if !strings.HasPrefix(r.loc, "/app/passkeys") {
		t.Errorf("an owner went to %s", r.loc)
	}
	var role, name string
	if err := w.su.QueryRow(`SELECT role, name FROM pqr.app_user WHERE email = 'pat@alpha-sso-pqr.com' AND tenant_id = $1`, w.tenant[gA]).Scan(&role, &name); err != nil {
		t.Fatal(err)
	}
	if role != "owner" || name != "Pat Lee" {
		t.Errorf("%s %q", role, name)
	}
	must(t, c.get("/app/suppliers"), http.StatusOK, "pat@alpha-sso-pqr.com")
	must(t, c.get("/app/settings/api"), http.StatusSeeOther) // an owner still proves a passkey
	// The state is single-use: the cookie is gone.
	must(t, c.get("/app/sso/callback?code=code-owner&state="+url.QueryEscape(state)), http.StatusBadRequest)

	c, state = start("sam@alpha-sso-pqr.com")
	must(t, c.get("/app/sso/callback?code=code-plain&state="+url.QueryEscape(state)), http.StatusSeeOther, "/app/")
	w.su.QueryRow(`SELECT role FROM pqr.app_user WHERE email = 'sam@alpha-sso-pqr.com'`).Scan(&role) //nolint:errcheck
	if role != "viewer" {
		t.Errorf("default role %s", role)
	}
	for code, why := range map[string]string{"code-domain": "not one your organisation has verified", "code-conn": "did not complete", "code-org": "not one",
		"code-unknown": "did not complete"} {
		c, state = start("pat@alpha-sso-pqr.com")
		must(t, c.get("/app/sso/callback?code="+code+"&state="+url.QueryEscape(state)), http.StatusBadRequest, why)
	}
	var n int
	w.su.QueryRow(`SELECT count(*) FROM pqr.app_user WHERE email IN ('eve@elsewhere-pqr.com', 'x@alpha-sso-pqr.com', 'y@alpha-sso-pqr.com')`).Scan(&n) //nolint:errcheck
	if n != 0 {
		t.Errorf("%d users provisioned from refused sign-ins", n)
	}

	// Domain verification by DNS TXT record.
	owner := w.as(w.person("uBo"))
	must(t, owner.get("/app/settings/sso"), http.StatusOK, "conn_BETA-SSO", "_pqr-verify.beta-sso-pqr.com", "BETA-DOMAIN-TOKEN")
	must(t, owner.post("/app/settings/sso/domains", url.Values{"domain": {"www.beta-two-pqr.com"}}), http.StatusBadRequest, "registrable")
	must(t, owner.post("/app/settings/sso/domains", url.Values{"domain": {"beta-two-pqr.com"}}), http.StatusSeeOther)
	txt := map[string][]string{}
	w.s.SSO.LookupTXT = func(_ context.Context, name string) ([]string, error) { return txt[name], nil }
	must(t, owner.post("/app/settings/sso/domains/verify", url.Values{"domain": {"beta-sso-pqr.com"}}), http.StatusBadRequest, "No TXT record")
	txt["_pqr-verify.beta-sso-pqr.com"] = []string{"something else", "pqr-verify=BETA-DOMAIN-TOKEN"}
	must(t, owner.post("/app/settings/sso/domains/verify", url.Values{"domain": {"beta-sso-pqr.com"}}), http.StatusSeeOther)
	must(t, owner.get("/app/settings/sso"), http.StatusOK, "verified")
	// Alpha's verified domain cannot be claimed by Beta.
	must(t, owner.post("/app/settings/sso/domains", url.Values{"domain": {"alpha-sso-pqr.com"}}), http.StatusSeeOther)
	var tok string
	w.su.QueryRow(`SELECT token FROM pqr.tenant_domain WHERE tenant_id = $1 AND domain = 'alpha-sso-pqr.com'`, w.tenant[gB]).Scan(&tok) //nolint:errcheck
	txt["_pqr-verify.alpha-sso-pqr.com"] = []string{tok}
	must(t, owner.post("/app/settings/sso/domains/verify", url.Values{"domain": {"alpha-sso-pqr.com"}}), http.StatusBadRequest, "already verified")
}
