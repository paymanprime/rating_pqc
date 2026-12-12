package app

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/web/webauthn/webauthntest"
)

// freshSession is a session for p that has not proved a passkey.
func (w *world) freshSession(p principal) *client {
	c := w.as(p)
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	h := sha256.Sum256(raw)
	if _, err := w.su.Exec(`INSERT INTO pqr.session (hash, email, user_id) VALUES ($1, $2, $3)`, h[:], p.email, p.user); err != nil {
		w.t.Fatal(err)
	}
	for _, ck := range c.cookies {
		if ck.Name == "pqr_session" {
			ck.Value = base64.RawURLEncoding.EncodeToString(raw)
		}
	}
	c.csrf = w.s.mac("session:" + base64.RawURLEncoding.EncodeToString(h[:]))
	return c
}

func options(t *testing.T, c *client, purpose string) []byte {
	t.Helper()
	r := c.post("/app/passkeys/options", url.Values{"purpose": {purpose}})
	if r.code != http.StatusOK {
		t.Fatalf("options: %d %s", r.code, r.body)
	}
	var o struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal([]byte(r.body), &o); err != nil {
		t.Fatal(err)
	}
	ch, _ := base64.RawURLEncoding.DecodeString(o.Challenge)
	return ch
}

const rpID, origin = "pqr.test", "http://pqr.test"

// An owner without a proved passkey is stopped at owner-only routes; adding
// one proves it for the session; a later session proves it by signing in
// with it. Challenges are single-use and bound to the session.
func TestPasskeys(t *testing.T) {
	w := newWorld(t)
	if w.s.rp().ID != rpID || w.s.rp().Origin != origin {
		t.Fatalf("relying party %+v", w.s.rp())
	}
	owner := w.freshSession(w.person("uAo"))
	r := owner.get("/app/settings/api")
	must(t, r, http.StatusSeeOther)
	if r.loc != "/app/passkeys?next=%2Fapp%2Fsettings%2Fapi" {
		t.Errorf("redirect %q", r.loc)
	}
	must(t, owner.post("/app/settings/api/keys", url.Values{"name": {"x"}, "scope": {"read"}, "days": {"90"}}), http.StatusForbidden, "Passkey needed")
	must(t, owner.get("/app/suppliers"), http.StatusOK) // not owner-only
	must(t, owner.get("/app/passkeys"), http.StatusOK, "Add a passkey to continue", "passkey.js")
	if owner.get("/app/passkeys").hdr.Get("Content-Security-Policy") == csp {
		t.Error("the passkey page cannot run its script")
	}
	must(t, owner.post("/app/passkeys/options", url.Values{"purpose": {"assert"}}), http.StatusBadRequest, "no passkey yet")

	a := webauthntest.New()
	ch := options(t, owner, "register")
	cd, att := a.Create(rpID, origin, ch)
	form := url.Values{"client_data": {b64(cd)}, "attestation": {b64(att)}, "name": {"laptop"}}
	must(t, owner.post("/app/passkeys/register", form), http.StatusSeeOther, "Passkey+added")
	must(t, owner.post("/app/passkeys/register", form), http.StatusBadRequest, "expired") // the challenge is spent
	must(t, owner.get("/app/settings/api"), http.StatusOK)

	// A new session of the same owner proves it by signing in with the passkey.
	later := w.freshSession(w.person("uAo"))
	must(t, later.get("/app/settings/api"), http.StatusSeeOther)
	ch = options(t, later, "assert")
	cd, ad, sig := a.Get(rpID, origin, ch)
	af := url.Values{"id": {b64(a.ID)}, "client_data": {b64(cd)}, "authenticator_data": {b64(ad)}, "signature": {b64(sig)}, "next": {"/app/settings/api"}}
	// Another session cannot spend this session's challenge.
	other := w.freshSession(w.person("uAo"))
	must(t, other.post("/app/passkeys/assert", af), http.StatusBadRequest, "expired")
	af.Del("csrf")
	r = later.post("/app/passkeys/assert", af)
	must(t, r, http.StatusSeeOther)
	if !strings.HasPrefix(r.loc, "/app/settings/api?notice=Passkey+verified.") {
		t.Errorf("redirect %q", r.loc)
	}
	must(t, later.get("/app/settings/api"), http.StatusOK)

	// A copied key (its counter does not grow) is refused.
	clone := *a
	clone.Count = 0
	ch = options(t, other, "assert")
	cd, ad, sig = clone.Get(rpID, origin, ch)
	must(t, other.post("/app/passkeys/assert", url.Values{"id": {b64(a.ID)}, "client_data": {b64(cd)}, "authenticator_data": {b64(ad)},
		"signature": {b64(sig)}}), http.StatusBadRequest, "counter")
	// Beta's owner cannot use Alpha's passkey, nor remove it.
	beta := w.freshSession(w.person("uBo"))
	ch2 := options(t, beta, "register")
	b := webauthntest.New()
	cd, att = b.Create(rpID, origin, ch2)
	must(t, beta.post("/app/passkeys/register", url.Values{"client_data": {b64(cd)}, "attestation": {b64(att)}}), http.StatusSeeOther)
	ch = options(t, beta, "assert")
	cd, ad, sig = a.Get(rpID, origin, ch)
	must(t, beta.post("/app/passkeys/assert", url.Values{"id": {b64(a.ID)}, "client_data": {b64(cd)}, "authenticator_data": {b64(ad)},
		"signature": {b64(sig)}}), http.StatusBadRequest, "not one of yours")
	must(t, beta.post("/app/passkeys/remove", url.Values{"id": {b64(a.ID)}}), http.StatusNotFound)
	// A wrong origin is refused at registration.
	ch = options(t, other, "register")
	cd, att = webauthntest.New().Create(rpID, "https://evil.example", ch)
	must(t, other.post("/app/passkeys/register", url.Values{"client_data": {b64(cd)}, "attestation": {b64(att)}}), http.StatusBadRequest, "origin")
	must(t, owner.post("/app/passkeys/remove", url.Values{"id": {b64(a.ID)}}), http.StatusSeeOther)
	var n int
	w.su.QueryRow(`SELECT count(*) FROM pqr.passkey WHERE email = 'owner@alpha.example'`).Scan(&n) //nolint:errcheck
	if n != 0 {
		t.Errorf("%d passkeys left", n)
	}
}
