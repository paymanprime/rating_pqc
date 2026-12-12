package app

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// A buyer asks for a pack, which is queued for the worker; downloads only
// its own ready packs; and gets contract clauses filled from a supplier's
// findings, marked as drafts until counsel approves them.
func TestExportsAndClauses(t *testing.T) {
	w := newWorld(t)
	analyst, viewer := w.as(w.person("uAa")), w.as(w.person("uAv"))
	must(t, analyst.get("/app/exports"), http.StatusOK, "Build a pack", "ALPHA-EXPORT-ERROR", "/app/exports/"+w.ids["xA"]+"/download",
		"never claims compliance", "Digital Operational Resilience Act")
	must(t, viewer.get("/app/exports"), http.StatusOK, "/app/exports/"+w.ids["xA"]+"/download")
	if strings.Contains(viewer.get("/app/exports").body, "Build a pack") {
		t.Error("a viewer is offered the form")
	}
	must(t, viewer.post("/app/exports", url.Values{"as_of": {"2026-12-01"}}), http.StatusForbidden)
	must(t, analyst.post("/app/exports", url.Values{"as_of": {"2099-01-01"}}), http.StatusBadRequest, "to today")
	must(t, analyst.post("/app/exports", url.Values{"as_of": {"2026-12-01"}}), http.StatusSeeOther)
	must(t, analyst.post("/app/exports", url.Values{"as_of": {"2026-12-02"}}), http.StatusSeeOther)
	must(t, analyst.post("/app/exports", url.Values{"as_of": {"2026-12-03"}}), http.StatusBadRequest, "already being built")
	var jobs int
	if err := w.su.QueryRow(`SELECT count(*) FROM job WHERE kind = 'export_pack' AND args->>'tenant' = $1`, w.tenant[gA]).Scan(&jobs); err != nil {
		t.Fatal(err)
	}
	if jobs != 2 {
		t.Errorf("%d jobs", jobs)
	}
	d := viewer.get("/app/exports/" + w.ids["xA"] + "/download")
	must(t, d, http.StatusOK, "ALPHA-PACK-BYTES")
	must(t, viewer.get("/app/exports/"+w.ids["xAf"]+"/download"), http.StatusNotFound)
	must(t, viewer.get("/app/exports/"+w.ids["xB"]+"/download"), http.StatusNotFound)

	clauses := "/app/suppliers/" + w.sup[gSX] + "/clauses"
	must(t, analyst.get(clauses), http.StatusOK, "Choose the date")
	// An endpoint Alpha declared that our probes have never reached.
	if _, err := w.su.Exec(`INSERT INTO pqr.endpoint (supplier_id, tenant_id, host, port, protocol, source, attribution)
		VALUES ($1, $2, 'vault.xmail.example', 22, 'ssh', 'buyer', 'declared')`, w.sup[gSX], w.tenant[gA]); err != nil {
		t.Fatal(err)
	}
	page := analyst.get(clauses + "?fix_by=2027-06-30&notice=45")
	must(t, page, http.StatusOK, "Xmail shall, by 30 June 2027, remedy the following finding on a-only.xmail.example:443/tls",
		"By 30 June 2027, Xmail shall produce E4 evidence of a hybrid post-quantum key-establishment group on vault.xmail.example:22/ssh",
		"within 45 days", "Do not put it in a contract until counsel has approved it")
	if strings.Contains(page.body, "b-only.xmail.example") {
		t.Error("Beta's declared endpoint is in Alpha's clauses")
	}
	must(t, analyst.get(clauses+"?fix_by=2027-06-30&notice=0"), http.StatusBadRequest)
	must(t, w.as(w.person("uBo")).get("/app/suppliers/"+w.sup[gSA]+"/clauses"), http.StatusNotFound)
}
