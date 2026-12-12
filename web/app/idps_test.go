package app

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Stage 5: a buyer sees the providers it may see and the 1.1 preview,
// declares one (SAML only on the supplier's domain), and removes only its own.
func TestIdentityProviders(t *testing.T) {
	w := newWorld(t)
	owner, viewer := w.as(w.person("uAo")), w.as(w.person("uAv"))
	SX := w.sup[gSX]
	page := owner.get("/app/suppliers/" + SX)
	must(t, page, http.StatusOK, "xmail-found-idp.example", "alpha-declared-saml", "Under method 1.1", "61.2")
	if strings.Contains(page.body, "beta-declared-oidc") {
		t.Error("Alpha sees Beta's provider")
	}
	must(t, owner.post("/app/suppliers/"+SX+"/idps", url.Values{"kind": {"saml"}, "url": {"https://okta.example/app/x/sso/saml/metadata"}}),
		http.StatusBadRequest, "supplier&#39;s own domain")
	must(t, owner.post("/app/suppliers/"+SX+"/idps", url.Values{"kind": {"oidc"}, "url": {"http://login.xmail.example"}}), http.StatusBadRequest)
	must(t, owner.post("/app/suppliers/"+SX+"/idps", url.Values{"kind": {"saml"}, "url": {"https://IdP.xmail.example/md?app=1"}, "entity": {"urn:x"}}),
		http.StatusSeeOther)
	var n int
	w.su.QueryRow(`SELECT count(*) FROM pqr.idp WHERE url = 'https://idp.xmail.example/md?app=1' AND entity = 'urn:x' AND tenant_id = $1`, w.tenant[gA]).Scan(&n) //nolint:errcheck
	if n != 1 {
		t.Fatalf("%d declared providers", n)
	}
	must(t, viewer.post("/app/suppliers/"+SX+"/idps", url.Values{"kind": {"oidc"}, "url": {"https://login.xmail.example"}}), http.StatusForbidden)
	must(t, owner.post("/app/idps/"+w.ids["iXB"]+"/remove", url.Values{}), http.StatusBadRequest)
	must(t, owner.post("/app/idps/"+w.ids["iX"]+"/remove", url.Values{}), http.StatusBadRequest) // discovered: not the buyer's to remove
	must(t, owner.post("/app/idps/"+w.ids["iXA"]+"/remove", url.Values{}), http.StatusSeeOther)
	if strings.Contains(owner.get("/app/suppliers/"+SX).body, "alpha-declared-saml") {
		t.Error("a removed provider is still shown")
	}
}
