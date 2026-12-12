package app

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestOnPremScreens: a buyer's analyst asks for a batch for a supplier on
// its list; the worker signs it; the batch and signature download; a bad
// upload is refused with its reason and spends nothing; a viewer cannot ask
// or upload; another tenant sees none of it; the supplier sees its own
// batches, not the buyer's.
func TestOnPremScreens(t *testing.T) {
	w := newWorld(t)
	analyst, viewer, beta, sa := w.as(w.person("uAa")), w.as(w.person("uAv")), w.as(w.person("uBo")), w.as(w.person("uSA"))
	page := analyst.get("/app/onprem").body
	if !strings.Contains(page, "Ask for a batch") || !strings.Contains(page, "Acmepay") || !strings.Contains(page, "cosign verify") {
		t.Fatal("the analyst's page lacks the form or the instructions")
	}
	if strings.Contains(viewer.get("/app/onprem").body, "Ask for a batch") {
		t.Error("a viewer is offered the form")
	}
	issue := func() url.Values {
		return url.Values{"supplier": {w.sup[gSA]}, "endpoints": {"api.acmepay.example 10.0.0.5:443"}, "attempts": {"3"}, "days": {"14"}}
	}
	must(t, viewer.post("/app/onprem", issue()), http.StatusForbidden)
	must(t, analyst.post("/app/onprem", url.Values{"supplier": {w.sup[gSA]}, "endpoints": {"nowhere.example"}, "attempts": {"3"}, "days": {"14"}}),
		http.StatusBadRequest, "not one of the supplier")
	must(t, analyst.post("/app/onprem", url.Values{"supplier": {w.sup[gSB]}, "endpoints": {"api.ledgerline.example"}, "attempts": {"3"}, "days": {"14"}}),
		http.StatusBadRequest, "cannot ask")
	must(t, analyst.post("/app/onprem", issue()), http.StatusSeeOther)
	var id string
	if err := w.su.QueryRow(`SELECT id::text FROM pqr.offline_batch WHERE tenant_id = $1 AND state = 'signing'`, w.tenant[gA]).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if n, err := w.s.OnPrem.SignPending(context.Background()); err != nil || n != 1 {
		t.Fatalf("signed %d: %v", n, err)
	}
	bj := analyst.get("/app/onprem/" + id + "/batch.json")
	if bj.code != http.StatusOK || !strings.Contains(bj.body, "api.acmepay.example") || !strings.Contains(bj.body, "10.0.0.5:443") {
		t.Fatalf("the batch: %d %s", bj.code, bj.body)
	}
	must(t, viewer.get("/app/onprem/"+id+"/batch.sig"), http.StatusOK, "signatures")
	must(t, beta.get("/app/onprem/"+id+"/batch.json"), http.StatusNotFound)
	must(t, sa.get("/portal/onprem/"+id+"/batch.json"), http.StatusNotFound)

	upload := func(c *client, path string, body []byte) resp {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("csrf", c.csrf)
		fw, _ := mw.CreateFormFile("log", "run.jsonl")
		_, _ = fw.Write(body)
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, baseURL+path, &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		for _, ck := range c.cookies {
			req.AddCookie(ck)
		}
		rec := httptest.NewRecorder()
		c.w.h.ServeHTTP(rec, req)
		return resp{code: rec.Code, body: rec.Body.String(), loc: rec.Header().Get("Location")}
	}
	must(t, upload(analyst, "/app/onprem/"+id+"/upload", []byte(`{"n":1}`+"\n")), http.StatusUnprocessableEntity, "nothing was spent")
	must(t, upload(viewer, "/app/onprem/"+id+"/upload", []byte(`{"n":1}`+"\n")), http.StatusForbidden)
	var spent, refusals int
	if err := w.su.QueryRow(`SELECT (SELECT count(*) FROM pqr.offline_challenge WHERE batch_id = $1 AND used_at IS NOT NULL), refusals
		FROM pqr.offline_batch WHERE id = $1`, id).Scan(&spent, &refusals); err != nil || spent != 0 || refusals != 1 {
		t.Errorf("spent %d refusals %d %v", spent, refusals, err)
	}
	if !strings.Contains(analyst.get("/app/onprem").body, "uploads refused") {
		t.Error("the refusal is not shown")
	}
	portal := sa.get("/portal/onprem").body
	if !strings.Contains(portal, "E3") || strings.Contains(portal, id[:8]) || !strings.Contains(portal, w.ids["obSA"][:8]) {
		t.Error("the supplier's page shows the buyer's batch, or not its own")
	}
}
