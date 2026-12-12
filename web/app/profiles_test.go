package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/profileadmin"
	"github.com/paymanprime/rating_pqc/score"
)

// TestProfileScreens: an owner starts a profile from a published one, saves
// it, sees the checks; a faulty profile shows its errors and cannot be
// approved; the author cannot approve; once the preview is stored a second
// owner approves, and the tenant's profile is the custom one; an analyst
// reads but cannot save or approve; settings offer the active profile.
func TestProfileScreens(t *testing.T) {
	w := newWorld(t)
	owner, analyst := w.as(w.person("uAo")), w.as(w.person("uAa"))
	tenantA := w.tenant[gA]
	var rescored []string
	w.s.RescoreTenant = func(_ context.Context, _ *sql.Tx, tenant string) error {
		rescored = append(rescored, tenant)
		return nil
	}
	post := func(c *client, path string, form url.Values) resp {
		f := url.Values{}
		for k, v := range form {
			f[k] = v
		}
		return c.post(path, f)
	}
	page := owner.get("/app/settings/profiles?base=cnsa-aligned").body
	if !strings.Contains(page, "New profile from cnsa-aligned") || !strings.Contains(page, "X25519MLKEM768") {
		t.Fatalf("the editor does not show the base profile")
	}
	base, _ := score.LookupProfile("cnsa-aligned")
	b, _ := json.Marshal(base)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	m["tls"].(map[string]any)["X25519"] = 0.9 // above its hybrid: an error
	faulty, _ := json.Marshal(m)
	r := post(owner, "/app/settings/profiles", url.Values{"name": {"faulty"}, "base": {"cnsa-aligned"}, "body": {string(faulty)}})
	if r.code != http.StatusSeeOther {
		t.Fatalf("save: %d", r.code)
	}
	var fid string
	if err := w.su.QueryRow(`SELECT id::text FROM pqr.custom_profile WHERE tenant_id = $1 AND name LIKE '%/faulty'`, tenantA).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	page = owner.get("/app/settings/profiles/" + fid).body
	if !strings.Contains(page, "monotone") || !strings.Contains(page, "Only a version with no errors") {
		t.Errorf("the faulty profile's page does not show its problems")
	}
	if code := post(analyst, "/app/settings/profiles", url.Values{"name": {"x"}, "base": {"cnsa-aligned"}, "body": {string(b)}}).code; code != http.StatusForbidden {
		t.Errorf("an analyst saved a profile: %d", code)
	}
	// A sound copy: ready; the author cannot approve; a second owner can,
	// once the preview is stored.
	if code := post(owner, "/app/settings/profiles", url.Values{"name": {"copy"}, "base": {"cnsa-aligned"}, "body": {string(b)}}).code; code != http.StatusSeeOther {
		t.Fatalf("save copy: %d", code)
	}
	var cid, author, state string
	if err := w.su.QueryRow(`SELECT id::text, created_by::text, state FROM pqr.custom_profile WHERE tenant_id = $1 AND name LIKE '%/copy'`, tenantA).
		Scan(&cid, &author, &state); err != nil || state != "ready" {
		t.Fatalf("copy: %s %v", state, err)
	}
	if code := post(owner, "/app/settings/profiles/"+cid+"/approve", nil).code; code != http.StatusBadRequest {
		t.Errorf("approved before the preview: %d", code)
	}
	pv, _ := json.Marshal(profileadmin.Preview{Suppliers: 2, Tau: 1, Movers: []profileadmin.Mover{{Supplier: "s", Name: "PREVIEW-MOVER", Before: 40, After: 40, BandBefore: "D", Now: "D"}}})
	if _, err := w.su.Exec(`UPDATE pqr.custom_profile SET preview = $2, previewed_at = now() WHERE id = $1`, cid, pv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(analyst.get("/app/settings/profiles/"+cid).body, "PREVIEW-MOVER") {
		t.Error("the analyst does not see the preview")
	}
	if code := post(owner, "/app/settings/profiles/"+cid+"/approve", nil).code; code != http.StatusBadRequest {
		t.Errorf("the author approved: %d", code)
	}
	var second string
	if err := w.su.QueryRow(`INSERT INTO pqr.app_user (email, tenant_id, role) VALUES ('second-owner@alpha.example', $1, 'owner') RETURNING id::text`, tenantA).Scan(&second); err != nil {
		t.Fatal(err)
	}
	w.ids["uAo2"] = second
	other := w.as(principal{name: "uAo2", group: gA, user: second, email: "second-owner@alpha.example"})
	if code := post(analyst, "/app/settings/profiles/"+cid+"/approve", nil).code; code != http.StatusForbidden {
		t.Errorf("an analyst approved: %d", code)
	}
	if r := post(other, "/app/settings/profiles/"+cid+"/approve", nil); r.code != http.StatusSeeOther {
		t.Fatalf("second owner's approval: %d %s", r.code, r.body)
	}
	var prof string
	_ = w.su.QueryRow(`SELECT profile FROM pqr.tenant WHERE id = $1`, tenantA).Scan(&prof)
	if !strings.HasSuffix(prof, "/copy") || len(rescored) != 1 || rescored[0] != tenantA {
		t.Fatalf("after approval: profile %s, re-scored %v", prof, rescored)
	}
	if !strings.Contains(owner.get("/app/settings").body, prof) {
		t.Error("settings do not offer the active custom profile")
	}
	file := analyst.get("/app/settings/profiles/" + cid + "/file")
	if file.code != http.StatusOK || !strings.Contains(file.body, `"profile": "`+prof+`"`) {
		t.Errorf("profile file: %d", file.code)
	}
}
