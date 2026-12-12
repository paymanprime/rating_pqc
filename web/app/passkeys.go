package app

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/tenancy"
	"github.com/paymanprime/rating_pqc/web/webauthn"
)

// Passkeys (Stage 4 plan, "Single sign-on and WebAuthn"): offered to every
// user, and required of owners: an owner's session must have proved a
// passkey before any owner-only page or action. (Signers prove a hardware
// key to their identity provider at every sign-in; see staff.go.)
func (s *Server) passkeyRoutes() []Route {
	return []Route{
		{"GET", "/app/passkeys", AnyUser, "", s.passkeys},
		{"POST", "/app/passkeys/options", AnyUser, "", s.passkeyOptions},
		{"POST", "/app/passkeys/register", AnyUser, "", s.passkeyRegister},
		{"POST", "/app/passkeys/assert", AnyUser, "", s.passkeyAssert},
		{"POST", "/app/passkeys/remove", AnyUser, "", s.passkeyRemove},
	}
}

// rp is the relying party: our host and origin.
func (s *Server) rp() webauthn.RP {
	u, _ := url.Parse(s.Cfg.BaseURL)
	return webauthn.RP{ID: u.Hostname(), Origin: u.Scheme + "://" + u.Host, Name: "PQC supplier ratings"}
}

// passkeyProved reports whether the call's session has proved a passkey.
func (s *Server) passkeyProved(c *Call) bool {
	var at sql.NullTime
	err := s.DB.QueryRowContext(c.R.Context(), `SELECT pqr.session_passkey($1)`, c.session).Scan(&at)
	return err == nil && at.Valid
}

type passkeyRow struct {
	ID, Name string
	Created  time.Time
	Used     sql.NullTime
}

type passkeyPage struct {
	Keys     []passkeyRow
	Proved   bool
	Required bool
	Next     string
}

func (s *Server) passkeys(c *Call) error {
	p := passkeyPage{Proved: s.passkeyProved(c), Required: c.P.Role == tenancy.Owner, Next: safeNext(c.R.URL.Query().Get("next"))}
	err := c.Tx(func(tx *sql.Tx) error {
		rs, err := tx.Query(`SELECT id, name, created_at, last_used_at FROM pqr.passkey ORDER BY created_at`)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var r passkeyRow
			var id []byte
			if err := rs.Scan(&id, &r.Name, &r.Created, &r.Used); err != nil {
				return err
			}
			r.ID = base64.RawURLEncoding.EncodeToString(id)
			p.Keys = append(p.Keys, r)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	// This page runs the WebAuthn calls: our own script, and requests to us.
	c.W.Header().Set("Content-Security-Policy", csp+"; script-src 'self'; connect-src 'self'")
	return c.render("passkeys", "Passkeys", p)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func formBytes(c *Call, name string, max int) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(c.R.PostFormValue(name))
	if err != nil || len(b) == 0 || len(b) > max {
		return nil, Bad("The browser's answer was incomplete. Try again.")
	}
	return b, nil
}

// passkeyOptions issues a challenge, bound to this session, and returns the
// options for navigator.credentials.create or .get.
func (s *Server) passkeyOptions(c *Call) error {
	purpose := c.R.PostFormValue("purpose")
	if purpose != "register" && purpose != "assert" {
		return Bad("Unknown request.")
	}
	ch := make([]byte, 32)
	if _, err := rand.Read(ch); err != nil {
		return err
	}
	var ids [][]byte
	err := tenancy.Tx(c.R.Context(), s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`SELECT pqr.webauthn_challenge_put($1, $2, $3, $4)`, ch, c.Email, purpose, c.session); err != nil {
			return err
		}
		rs, err := tx.Query(`SELECT id FROM pqr.passkeys_of($1)`, c.Email)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var id []byte
			if err := rs.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	rp := s.rp()
	var creds []map[string]string
	for _, id := range ids {
		creds = append(creds, map[string]string{"type": "public-key", "id": b64(id)})
	}
	if creds == nil {
		creds = []map[string]string{}
	}
	var out map[string]any
	if purpose == "register" {
		uh := sha256.Sum256([]byte("pqr-user:" + strings.ToLower(c.Email)))
		out = map[string]any{"challenge": b64(ch), "rp": map[string]string{"id": rp.ID, "name": rp.Name},
			"user": map[string]string{"id": b64(uh[:16]), "name": c.Email, "displayName": c.Email},
			"pubKeyCredParams": []map[string]any{{"type": "public-key", "alg": webauthn.ES256}, {"type": "public-key", "alg": webauthn.EdDSA},
				{"type": "public-key", "alg": webauthn.RS256}},
			"timeout": 120000, "attestation": "none", "excludeCredentials": creds,
			"authenticatorSelection": map[string]any{"residentKey": "preferred", "userVerification": "required"}}
	} else {
		if len(ids) == 0 {
			return Bad("You have no passkey yet. Add one first.")
		}
		out = map[string]any{"challenge": b64(ch), "rpId": rp.ID, "allowCredentials": creds, "timeout": 120000, "userVerification": "required"}
	}
	c.W.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(c.W).Encode(out)
}

// take spends a challenge issued to this session for this purpose.
func (s *Server) take(c *Call, challenge []byte, purpose string) error {
	var email string
	err := tenancy.Tx(c.R.Context(), s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT email FROM pqr.webauthn_challenge_take($1, $2, $3)`, challenge, purpose, c.session).Scan(&email)
	})
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !strings.EqualFold(email, c.Email)) {
		return Bad("The request has expired. Try again.")
	}
	return err
}

// challengeOf reads the challenge the browser signed over, to look it up.
func challengeOf(clientData []byte) []byte {
	var cd struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(clientData, &cd)
	b, _ := base64.RawURLEncoding.DecodeString(cd.Challenge)
	return b
}

func (s *Server) passkeyRegister(c *Call) error {
	cd, err := formBytes(c, "client_data", 4096)
	if err != nil {
		return err
	}
	att, err := formBytes(c, "attestation", 16384)
	if err != nil {
		return err
	}
	name := strings.TrimSpace(c.R.PostFormValue("name"))
	if name == "" {
		name = "passkey"
	}
	if len(name) > 60 {
		return Bad("Name the passkey in at most 60 characters.")
	}
	ch := challengeOf(cd)
	if err := s.take(c, ch, "register"); err != nil {
		return err
	}
	cred, err := s.rp().Register(ch, cd, att)
	if err != nil {
		return Bad("The passkey was not accepted: %s.", strings.TrimPrefix(err.Error(), "webauthn: not accepted: "))
	}
	err = c.Tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO pqr.passkey (id, email, public_key, alg, sign_count, name) VALUES ($1, $2, $3, $4, $5, $6)`,
			cred.ID, strings.ToLower(c.Email), cred.PublicKey, cred.Alg, int64(cred.Count), name); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "passkey.add", "passkey:"+b64(cred.ID)[:16], name)
	})
	if err != nil {
		return err
	}
	// Registering with user verification is itself a proof for this session.
	if err := tenancy.Tx(c.R.Context(), s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var ok bool
		return tx.QueryRow(`SELECT pqr.passkey_used($1, $2, $3)`, cred.ID, int64(cred.Count), c.session).Scan(&ok)
	}); err != nil {
		return err
	}
	return c.redirect("/app/passkeys", "Passkey added.")
}

func (s *Server) passkeyAssert(c *Call) error {
	id, err := formBytes(c, "id", 1023)
	if err != nil {
		return err
	}
	cd, err := formBytes(c, "client_data", 4096)
	if err != nil {
		return err
	}
	ad, err := formBytes(c, "authenticator_data", 4096)
	if err != nil {
		return err
	}
	sig, err := formBytes(c, "signature", 1024)
	if err != nil {
		return err
	}
	ch := challengeOf(cd)
	if err := s.take(c, ch, "assert"); err != nil {
		return err
	}
	var cred webauthn.Credential
	var email string
	var count int64
	err = tenancy.Tx(c.R.Context(), s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT email, public_key, alg, sign_count FROM pqr.passkey_for($1)`, id).Scan(&email, &cred.PublicKey, &cred.Alg, &count)
	})
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !strings.EqualFold(email, c.Email)) {
		return Bad("That passkey is not one of yours.")
	}
	if err != nil {
		return err
	}
	cred.ID, cred.Count = id, uint32(count)
	n, err := s.rp().Assert(ch, cred, cd, ad, sig)
	if err != nil {
		return Bad("The passkey was not accepted: %s.", strings.TrimPrefix(err.Error(), "webauthn: not accepted: "))
	}
	var ok bool
	if err := tenancy.Tx(c.R.Context(), s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT pqr.passkey_used($1, $2, $3)`, id, int64(n), c.session).Scan(&ok)
	}); err != nil {
		return err
	}
	if !ok {
		return Bad("The passkey's counter went backwards: it may have been copied. Remove it and add a new one.")
	}
	_ = c.Tx(func(tx *sql.Tx) error {
		return tenancy.Audit(c.R.Context(), tx, c.P, "passkey.verify", "user:"+c.P.User, "")
	})
	if next := safeNext(c.R.PostFormValue("next")); next != "" {
		return c.redirect(next, "Passkey verified.")
	}
	return c.redirect("/app/passkeys", "Passkey verified.")
}

func (s *Server) passkeyRemove(c *Call) error {
	id, err := formBytes(c, "id", 1023)
	if err != nil {
		return err
	}
	err = c.Tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM pqr.passkey WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "passkey.remove", "passkey:"+b64(id)[:min(16, len(b64(id)))], "")
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/passkeys", "Passkey removed.")
}

// requirePasskey stops an owner whose session has not proved a passkey.
func (s *Server) requirePasskey(c *Call, rt Route) bool {
	if !s.RequirePasskeys || rt.Who != OwnerOnly || c.P.Role != tenancy.Owner || s.passkeyProved(c) {
		return true
	}
	if c.R.Method == http.MethodGet {
		http.Redirect(c.W, c.R, "/app/passkeys?next="+url.QueryEscape(c.R.URL.Path), http.StatusSeeOther)
		return false
	}
	s.page(c.W, http.StatusForbidden, "error", c.view("Passkey needed", "Owners prove a passkey before changing settings, users or keys. Go to Passkeys, then try again."))
	return false
}
