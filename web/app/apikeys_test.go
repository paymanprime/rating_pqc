package app

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

var tokenRE = regexp.MustCompile(`pqr_((?:us|eu)[0-9a-f]{22}|[0-9a-f]{24})_([A-Za-z0-9_-]{43})`)
var secretRE = regexp.MustCompile(`<pre class="answer">([0-9a-f]{64})</pre>`)

// An owner makes a key, sees it once, rotates it (the old one lasts a day)
// and revokes it; webhooks likewise. Analysts and viewers may not.
func TestAPISettings(t *testing.T) {
	w := newWorld(t)
	owner := w.as(w.person("uAo"))
	must(t, w.as(w.person("uAa")).get("/app/settings/api"), http.StatusForbidden)
	must(t, w.as(w.person("uAa")).post("/app/settings/api/keys", url.Values{"name": {"x"}, "scope": {"read"}, "days": {"90"}}), http.StatusForbidden)
	page := owner.post("/app/settings/api/keys", url.Values{"name": {"GRC sync"}, "scope": {"write"}, "days": {"90"}})
	must(t, page, http.StatusOK, "Copy it now", "GRC sync")
	m := tokenRE.FindStringSubmatch(page.body)
	if m == nil {
		t.Fatalf("no token shown:\n%s", page.body)
	}
	sec, _ := base64.RawURLEncoding.DecodeString(m[2])
	want := sha256.Sum256(sec)
	var stored []byte
	var scopes string
	var expires time.Time
	if err := w.su.QueryRow(`SELECT secret_sha256, array_to_string(scopes, ','), expires_at FROM pqr.api_key WHERE id = $1`, m[1]).Scan(&stored, &scopes, &expires); err != nil {
		t.Fatal(err)
	}
	if string(stored) != string(want[:]) || scopes != "write" || expires.Before(time.Now().Add(89*24*time.Hour)) {
		t.Errorf("stored %x %s %v", stored, scopes, expires)
	}
	if again := owner.get("/app/settings/api"); strings.Contains(again.body, m[2]) {
		t.Error("the secret is shown again")
	}
	// Rotation: a new key with the same name and scope; the old one expires within a day.
	rot := owner.post("/app/settings/api/keys/"+m[1]+"/rotate", url.Values{})
	must(t, rot, http.StatusOK, "Copy it now")
	m2 := tokenRE.FindStringSubmatch(rot.body)
	if m2 == nil || m2[1] == m[1] {
		t.Fatal("no new key")
	}
	w.su.QueryRow(`SELECT expires_at FROM pqr.api_key WHERE id = $1`, m[1]).Scan(&expires) //nolint:errcheck
	if d := time.Until(expires); d > 24*time.Hour || d < 23*time.Hour {
		t.Errorf("the old key expires in %v", d)
	}
	var n int
	w.su.QueryRow(`SELECT count(*) FROM pqr.api_key WHERE name = 'GRC sync' AND scopes = '{write}'`).Scan(&n) //nolint:errcheck
	if n != 2 {
		t.Errorf("%d keys", n)
	}
	must(t, owner.post("/app/settings/api/keys/"+m2[1]+"/revoke", url.Values{}), http.StatusSeeOther)
	must(t, owner.post("/app/settings/api/keys/"+m2[1]+"/revoke", url.Values{}), http.StatusNotFound)
	// Beta's owner cannot touch Alpha's key.
	must(t, w.as(w.person("uBo")).post("/app/settings/api/keys/"+m[1]+"/revoke", url.Values{}), http.StatusNotFound)

	// Webhooks.
	must(t, owner.post("/app/settings/api/webhooks", url.Values{"url": {"http://hooks.alpha.example.com/x"}, "event_rating_changed": {"on"}}),
		http.StatusBadRequest, "https://")
	must(t, owner.post("/app/settings/api/webhooks", url.Values{"url": {"https://hooks.alpha-pqr-test.com/x"}}), http.StatusBadRequest, "at least one event")
	hp := owner.post("/app/settings/api/webhooks", url.Values{"url": {"https://hooks.alpha-pqr-test.com/x"}, "event_rating_changed": {"on"},
		"event_dispute_updated": {"on"}})
	must(t, hp, http.StatusOK, "signing secret", "rating.changed, dispute.updated")
	s1 := secretRE.FindStringSubmatch(hp.body)
	if s1 == nil {
		t.Fatalf("no secret:\n%s", hp.body)
	}
	var hook string
	w.su.QueryRow(`SELECT id::text FROM pqr.webhook WHERE url = 'https://hooks.alpha-pqr-test.com/x'`).Scan(&hook) //nolint:errcheck
	rp := owner.post("/app/settings/api/webhooks/"+hook+"/rotate", url.Values{})
	must(t, rp, http.StatusOK, "signing secret")
	s2 := secretRE.FindStringSubmatch(rp.body)
	var cur, old string
	if err := w.su.QueryRow(`SELECT encode(secret, 'hex'), encode(old_secret, 'hex') FROM pqr.webhook WHERE id = $1`, hook).Scan(&cur, &old); err != nil {
		t.Fatal(err)
	}
	if s2 == nil || cur != s2[1] || old != s1[1] {
		t.Errorf("rotation: %v %s %s", s2, cur, old)
	}
	must(t, w.as(w.person("uBo")).post("/app/settings/api/webhooks/"+hook+"/rotate", url.Values{}), http.StatusNotFound)
	must(t, owner.post("/app/settings/api/webhooks/"+hook+"/disable", url.Values{}), http.StatusSeeOther)
	must(t, owner.post("/app/settings/api/webhooks/"+hook+"/rotate", url.Values{}), http.StatusNotFound)
	must(t, owner.get("/app/settings/api"), http.StatusOK, "off since", "ALPHA-DELIVERY-ERROR")
}
