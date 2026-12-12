package app

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/region"
)

// X-08, the web application: a signed-in buyer whose organisation lives in
// the other region is redirected there (GET) or told where to go (any other
// method), and never served; a supplier's portal is unaffected.
func TestRegionRedirect(t *testing.T) {
	w := newWorld(t)
	w.s.Region = region.Config{Local: "us", URLs: map[string]string{"us": "https://app.pqr.test", "eu": "https://eu.app.pqr.test"}}
	owner := w.as(w.person("uAo"))
	must(t, owner.get("/app/suppliers"), http.StatusOK)
	if _, err := w.su.Exec(`UPDATE directory.tenant_region SET region = 'eu' WHERE tenant_id = $1`, w.tenant[gA]); err != nil {
		t.Fatal(err)
	}
	r := owner.get("/app/suppliers?view=all")
	if r.code != http.StatusTemporaryRedirect || r.loc != "https://eu.app.pqr.test/app/suppliers?view=all" {
		t.Fatalf("GET: %d %q", r.code, r.loc)
	}
	if strings.Contains(r.body, "Acmepay") {
		t.Error("a redirect carries data")
	}
	p := owner.post("/app/settings", url.Values{"profile": {"cnsa-aligned"}, "z": {"6"}})
	must(t, p, http.StatusMisdirectedRequest, "eu.app.pqr.test")
	var prof string
	w.su.QueryRow(`SELECT profile FROM pqr.tenant WHERE id = $1`, w.tenant[gA]).Scan(&prof) //nolint:errcheck
	if prof != "cnsa-aligned" {
		t.Errorf("the US stack changed a moved tenant's settings: %s", prof)
	}
	must(t, w.as(w.person("uBo")).get("/app/suppliers"), http.StatusOK)
	must(t, w.as(w.person("uSA")).get("/portal/"), http.StatusOK)
	// The EU stack serves Alpha.
	w.s.Region.Local = "eu"
	must(t, owner.get("/app/suppliers"), http.StatusOK)
	if r := w.as(w.person("uBo")).get("/app/suppliers"); r.code != http.StatusTemporaryRedirect || !strings.HasPrefix(r.loc, "https://app.pqr.test/") {
		t.Errorf("Beta on the EU stack: %d %q", r.code, r.loc)
	}
}
