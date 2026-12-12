package idpfind

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestIssuer(t *testing.T) {
	for in, want := range map[string]string{
		"https://login.microsoftonline.com/0a1b2c3d-0000-4000-8000-000000000000/oauth2/v2.0/authorize?client_id=x": "https://login.microsoftonline.com/0a1b2c3d-0000-4000-8000-000000000000/v2.0",
		"https://acme.okta.com/oauth2/default/v1/authorize":                                                        "https://acme.okta.com/oauth2/default",
		"https://acme.okta.com/oauth2/v1/authorize":                                                                "https://acme.okta.com",
		"https://sso.acme.example/realms/staff/protocol/openid-connect/auth":                                       "https://sso.acme.example/realms/staff",
		"https://id.acme.example/connect/authorize":                                                                "https://id.acme.example",
		"https://id.acme.example/as/authorization.oauth2":                                                          "https://id.acme.example",
		"https://accounts.acme.example/o/oauth2/auth":                                                              "https://accounts.acme.example/o/oauth2",
	} {
		u, _ := url.Parse(in)
		if got := Issuer(u); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestFromURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://adfs.acme.example/adfs/ls/?SAMLRequest=abc":                                                                        "saml https://adfs.acme.example/FederationMetadata/2007-06/FederationMetadata.xml",
		"https://login.microsoftonline.com/0a1b2c3d-0000-4000-8000-000000000000/saml2?SAMLRequest=abc":                              "saml https://login.microsoftonline.com/0a1b2c3d-0000-4000-8000-000000000000/federationmetadata/2007-06/federationmetadata.xml",
		"https://idp.acme.example/sso?SAMLRequest=abc&RelayState=x":                                                                 "saml ",
		"https://acme.okta.com/oauth2/default/v1/authorize?client_id=c&response_type=code&redirect_uri=https://app.acme.example/cb": "oidc https://acme.okta.com/oauth2/default",
		"https://app.acme.example/login?next=/":                                                                                     "",
	} {
		u, _ := url.Parse(in)
		got := ""
		if c := FromURL(u, "redirect"); c != nil {
			got = c.Kind + " " + c.URL
		}
		if got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

func TestFromHTML(t *testing.T) {
	base, _ := url.Parse("https://app.supplier.example/login")
	page := `<html><body>
<form method="post" action="https://idp.supplier.example/saml/sso"><input type="hidden" name="SAMLRequest" value="x"><input name="RelayState"></form>
<form method="post" action="https://auth.supplier.example/u/login?state=a&amp;b=c"><input name="username"><input type="password" name="password"></form>
<form action="/search"><input name="q"></form>
<form action="http://insecure.example/login"><input type="password" name="p"></form>
</body></html>`
	cs := FromHTML(base, page)
	if len(cs) != 2 || cs[0].Kind != OIDC || cs[0].URL != "https://auth.supplier.example" || cs[1].Kind != SAML ||
		cs[1].SSO != "https://idp.supplier.example/saml/sso" {
		t.Errorf("candidates %+v", cs)
	}
	refresh := `<meta http-equiv="refresh" content="0; url=https://acme.okta.com/oauth2/v1/authorize?client_id=a&amp;response_type=code">`
	if cs := FromHTML(base, refresh); len(cs) != 1 || cs[0].URL != "https://acme.okta.com" || cs[0].Via != "refresh" {
		t.Errorf("refresh: %+v", cs)
	}
}

func TestFind(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/login", http.StatusFound)
		case "/login":
			http.Redirect(w, r, srv.URL+"/adfs/ls/?SAMLRequest=abc", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/plain":
			http.Redirect(w, r, strings.Replace(srv.URL, "https", "http", 1)+"/x", http.StatusFound)
		case "/page":
			_, _ = w.Write([]byte(`<form action="/adfs/ls/"><input name="SAMLRequest"></form>`))
		}
	}))
	defer srv.Close()
	c := srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	r, err := Find(context.Background(), c, srv.URL+"/")
	if err != nil || len(r.Candidates) != 1 || r.Candidates[0].Kind != SAML || len(r.Redirects) != 2 ||
		r.Candidates[0].URL != srv.URL+"/FederationMetadata/2007-06/FederationMetadata.xml" {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := Find(context.Background(), c, srv.URL+"/loop"); err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Errorf("loop: %v", err)
	}
	if _, err := Find(context.Background(), c, srv.URL+"/plain"); err == nil || !strings.Contains(err.Error(), "HTTPS only") {
		t.Errorf("plain: %v", err)
	}
	if r, err := Find(context.Background(), c, srv.URL+"/page"); err != nil || len(r.Candidates) != 1 || r.Candidates[0].Via != "form" {
		t.Errorf("page: %+v %v", r, err)
	}
}

func FuzzFromHTML(f *testing.F) {
	f.Add(`<form action="https://x.example/a"><input name="SAMLRequest"></form><meta http-equiv="refresh" content="0;url=https://y.example/authorize?client_id=a&response_type=code">`)
	base, _ := url.Parse("https://app.example/")
	f.Fuzz(func(t *testing.T, s string) {
		for _, c := range FromHTML(base, s) {
			if c.Kind != OIDC && c.Kind != SAML {
				t.Fatalf("kind %q", c.Kind)
			}
		}
	})
}
