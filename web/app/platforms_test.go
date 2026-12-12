package app

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestPlatformLicences: a supplier licenses a platform to all its graded
// evidence or to its own documents, sees its licences, and revokes them;
// it cannot license another supplier's document or revoke another's
// licence; buyers have nothing of it.
func TestPlatformLicences(t *testing.T) {
	w := newWorld(t)
	sa, sb := w.as(w.person("uSA")), w.as(w.person("uSB"))
	plat := w.ids["plat"]
	page := sa.get("/portal/grants").body
	if !strings.Contains(page, "DATA-PLATFORM-NAME") || !strings.Contains(page, "DATA-PLATFORM-ABOUT") {
		t.Fatal("the supplier is not offered the platform")
	}
	must(t, sa.post("/portal/platform-grants", url.Values{"platform": {plat}, "scope": {"all"}}), http.StatusSeeOther)
	must(t, sa.post("/portal/platform-grants", url.Values{"platform": {plat}, "scope": {"all"}}), http.StatusBadRequest, "already has that")
	must(t, sa.post("/portal/platform-grants", url.Values{"platform": {plat}, "scope": {"documents"}, "document": {w.ids["fSB"]}}), http.StatusBadRequest, "your uploads")
	must(t, sa.post("/portal/platform-grants", url.Values{"platform": {plat}, "scope": {"documents"}}), http.StatusBadRequest)
	must(t, sa.post("/portal/platform-grants", url.Values{"platform": {"00000000-0000-4000-8000-000000000000"}, "scope": {"all"}}), http.StatusBadRequest)
	var all string
	if err := w.su.QueryRow(`SELECT id::text FROM pqr.platform_grant WHERE supplier_id = $1 AND artefact_id IS NULL AND revoked_at IS NULL`, w.sup[gSA]).Scan(&all); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sa.get("/portal/grants").body, "all graded evidence and observations") {
		t.Error("the licence is not listed")
	}
	must(t, sb.post("/portal/platform-grants/"+all+"/revoke", nil), http.StatusNotFound)
	must(t, sa.post("/portal/platform-grants/"+all+"/revoke", nil), http.StatusSeeOther, "Revoked")
	var revoked bool
	if err := w.su.QueryRow(`SELECT revoked_at IS NOT NULL FROM pqr.platform_grant WHERE id = $1`, all).Scan(&revoked); err != nil || !revoked {
		t.Errorf("not revoked: %v", err)
	}
	must(t, sa.post("/portal/platform-grants/"+all+"/revoke", nil), http.StatusNotFound)
	must(t, w.as(w.person("uAo")).post("/portal/platform-grants", url.Values{"platform": {plat}, "scope": {"all"}}), http.StatusForbidden)
}
