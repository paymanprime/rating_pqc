// Package idpfind finds a supplier's identity provider from its sign-in page
// (Stage 5 plan, "Token-signing keys": "We find the identity provider from
// the supplier's sign-in page: where the login form posts, or the SAML
// redirect it issues."). It reads one page and follows at most three
// redirects, over HTTPS only, and reports candidates: an OpenID Connect
// issuer to read the key set of, or a SAML identity provider whose metadata
// URL is known or must be declared by the buyer.
package idpfind

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Kinds of identity provider.
const (
	OIDC = "oidc"
	SAML = "saml"
)

// Candidate is one identity provider the sign-in page leads to.
type Candidate struct {
	Kind string `json:"kind"`
	// URL is the OpenID issuer, or the SAML metadata URL; empty for a SAML
	// identity provider whose metadata location cannot be inferred.
	URL string `json:"url,omitempty"`
	// SSO is where the browser was sent (SAML) or the authorization endpoint (OIDC).
	SSO string `json:"sso,omitempty"`
	Via string `json:"via"` // redirect, form, refresh
}

// Result is what the page showed.
type Result struct {
	Page       string      `json:"page"`
	Redirects  []string    `json:"redirects,omitempty"`
	Candidates []Candidate `json:"candidates,omitempty"`
}

const maxPage = 512 << 10

// MaxRedirects bounds the hops followed from the sign-in page.
const MaxRedirects = 3

// Find reads the sign-in page. The client must not follow redirects itself
// and must go through the probes' address guard; Find follows HTTPS
// redirects, stopping at the first one that leads to an identity provider.
func Find(ctx context.Context, c *http.Client, page string) (*Result, error) {
	r := &Result{Page: page}
	u := page
	for hop := 0; ; hop++ {
		pu, err := url.Parse(u)
		if err != nil || pu.Scheme != "https" || pu.Host == "" {
			return r, fmt.Errorf("refusing %q: HTTPS only", u)
		}
		if c := FromURL(pu, "redirect"); c != nil && hop > 0 {
			r.Candidates = append(r.Candidates, *c)
			return r, nil
		}
		req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			return r, err
		}
		req.Header.Set("User-Agent", "pqr-probe/0.5 (+https://pqr.example/probing.txt)")
		req.Header.Set("Accept", "text/html")
		resp, err := c.Do(req)
		if err != nil {
			return r, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxPage))
		resp.Body.Close()
		if err != nil {
			return r, err
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			loc, err := resp.Location()
			if err != nil {
				return r, errors.New("redirect without a location")
			}
			if hop >= MaxRedirects {
				return r, fmt.Errorf("more than %d redirects", MaxRedirects)
			}
			r.Redirects = append(r.Redirects, loc.String())
			u = loc.String()
			continue
		}
		if resp.StatusCode != 200 {
			return r, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
		}
		r.Candidates = append(r.Candidates, FromHTML(pu, string(body))...)
		return r, nil
	}
}

var (
	formRe    = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	actionRe  = regexp.MustCompile(`(?i)\baction\s*=\s*["']([^"']+)["']`)
	inputRe   = regexp.MustCompile(`(?i)<input\b[^>]*\bname\s*=\s*["']([^"']+)["']`)
	passRe    = regexp.MustCompile(`(?i)<input\b[^>]*\btype\s*=\s*["']password["']`)
	refreshRe = regexp.MustCompile(`(?i)<meta\b[^>]*http-equiv\s*=\s*["']refresh["'][^>]*content\s*=\s*["'][^"']*url\s*=\s*([^"']+)["']`)
)

// FromHTML reads a page for forms that post to an identity provider (a SAML
// POST binding, or a password form on another host) and a meta refresh to one.
func FromHTML(base *url.URL, page string) []Candidate {
	var out []Candidate
	seen := map[string]bool{}
	add := func(c *Candidate) {
		if c != nil && !seen[c.Kind+c.URL+c.SSO] {
			seen[c.Kind+c.URL+c.SSO] = true
			out = append(out, *c)
		}
	}
	for _, m := range formRe.FindAllStringSubmatch(page, 20) {
		a := actionRe.FindStringSubmatch(m[1])
		if a == nil {
			continue
		}
		act, err := base.Parse(strings.TrimSpace(htmlUnescape(a[1])))
		if err != nil || act.Scheme != "https" {
			continue
		}
		names := map[string]bool{}
		for _, in := range inputRe.FindAllStringSubmatch(m[2], 50) {
			names[in[1]] = true
		}
		switch {
		case names["SAMLRequest"]:
			add(saml(act, "form"))
		case act.Hostname() != base.Hostname() && passRe.MatchString(m[2]):
			add(&Candidate{Kind: OIDC, URL: act.Scheme + "://" + act.Host, SSO: act.String(), Via: "form"})
		}
	}
	if m := refreshRe.FindStringSubmatch(page); m != nil {
		if ru, err := base.Parse(strings.TrimSpace(htmlUnescape(m[1]))); err == nil && ru.Scheme == "https" {
			add(FromURL(ru, "refresh"))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

func htmlUnescape(s string) string {
	return strings.NewReplacer("&amp;", "&", "&#38;", "&", "&quot;", `"`, "&#x2F;", "/", "&#47;", "/").Replace(s)
}

// FromURL recognises an identity provider from where a browser is sent: a
// SAML request (HTTP-Redirect binding), or an OpenID authorization request.
func FromURL(u *url.URL, via string) *Candidate {
	q := u.Query()
	switch {
	case q.Get("SAMLRequest") != "":
		c := saml(u, via)
		return c
	case q.Get("client_id") != "" && q.Get("response_type") != "":
		return &Candidate{Kind: OIDC, URL: Issuer(u), SSO: stripQuery(u), Via: via}
	}
	return nil
}

func stripQuery(u *url.URL) string {
	c := *u
	c.RawQuery, c.Fragment = "", ""
	return c.String()
}

// authSuffixes are authorization-endpoint paths below an issuer, longest first.
var authSuffixes = []string{
	"/protocol/openid-connect/auth", // Keycloak: issuer /realms/{realm}
	"/oauth2/v2.0/authorize",        // Microsoft Entra ID: issuer /{tenant}/v2.0
	"/oauth2/authorize",             // Entra ID v1, many others
	"/v1/authorize",                 // Okta: issuer /oauth2/{server} or the org
	"/connect/authorize",            // IdentityServer
	"/as/authorization.oauth2",      // PingFederate
	"/oauth/authorize",
	"/authorize",
	"/auth",
}

// Issuer guesses the issuer from an authorization endpoint. The guess is
// only a place to look: the probe reads issuer/.well-known/openid-configuration
// and takes the issuer the document names.
func Issuer(u *url.URL) string {
	p := strings.TrimSuffix(u.EscapedPath(), "/")
	for _, s := range authSuffixes {
		if strings.HasSuffix(p, s) {
			p = strings.TrimSuffix(p, s)
			if s == "/oauth2/v2.0/authorize" {
				p += "/v2.0"
			}
			if s == "/v1/authorize" && p == "/oauth2" { // Okta's org authorization server
				p = ""
			}
			break
		}
	}
	return u.Scheme + "://" + u.Host + p
}

var (
	entraSAML = regexp.MustCompile(`^/([0-9a-fA-F-]{36}|[a-z0-9.-]+)/saml2$`)
	adfs      = regexp.MustCompile(`(?i)^/adfs/ls/?$`)
)

// saml names a SAML identity provider and, where the product publishes its
// metadata at a known place, the metadata URL.
func saml(u *url.URL, via string) *Candidate {
	c := &Candidate{Kind: SAML, SSO: stripQuery(u), Via: via}
	host := u.Scheme + "://" + u.Host
	switch {
	case adfs.MatchString(u.Path):
		c.URL = host + "/FederationMetadata/2007-06/FederationMetadata.xml"
	case strings.EqualFold(u.Hostname(), "login.microsoftonline.com") && entraSAML.MatchString(u.Path):
		c.URL = host + "/" + entraSAML.FindStringSubmatch(u.Path)[1] + "/federationmetadata/2007-06/federationmetadata.xml"
	}
	return c
}
