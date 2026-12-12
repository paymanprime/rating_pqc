package oidcprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/score"
)

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestKeySet(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	pk, _, _ := ed25519.GenerateKey(rand.Reader)
	keys := []map[string]string{
		{"kid": "r", "kty": "RSA", "alg": "RS256", "use": "sig", "n": enc(rk.N.Bytes()), "e": "AQAB"},
		{"kid": "e", "kty": "EC", "alg": "ES384", "crv": "P-384", "x": enc(ek.X.Bytes()), "y": enc(ek.Y.Bytes())},
		{"kid": "o", "kty": "OKP", "alg": "EdDSA", "crv": "Ed25519", "x": enc(pk)},
		{"kid": "m", "kty": "AKP", "alg": "ML-DSA-65", "pub": enc(make([]byte, 1952))},
		{"kid": "bad", "kty": "AKP", "alg": "ML-DSA-65", "pub": enc(make([]byte, 1312))},
		{"kid": "x", "kty": "OKP", "crv": "X25519", "use": "enc", "x": enc(make([]byte, 32))},
	}
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "jwks_uri": srv.URL + "/keys",
				"id_token_signing_alg_values_supported": []string{"RS256", "ES384", "EdDSA", "ML-DSA-65"}})
		case "/keys":
			json.NewEncoder(w).Encode(map[string]any{"keys": keys})
		}
	}))
	defer srv.Close()
	r, err := Probe(context.Background(), srv.Client(), srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Key{}
	for _, k := range r.Keys {
		got[k.Kid] = k
	}
	if got["r"].ProfAlg != "rsa" || got["r"].Bits != 2048 || got["e"].Param != "P-384" || got["o"].ProfAlg != "ed25519" ||
		got["m"].Param != "ML-DSA-65" || len(r.Keys) != 4 || len(r.Skipped) != 2 {
		t.Fatalf("keys %+v skipped %v", r.Keys, r.Skipped)
	}
	t.Logf("keys %+v; skipped %v", r.Keys, r.Skipped)

	// The step to a method 1.1 asset: every signing key, the weakest deciding.
	a, notes := Asset(r, "oidc:"+srv.URL, 0.6, true)
	if a == nil || len(a.Keys) != 4 || a.Kind != score.AssetTokenSigning || len(notes) != 2 {
		t.Fatalf("asset %+v notes %v", a, notes)
	}
	if a, notes := Asset(&Result{Skipped: []string{"x: encryption key"}}, "oidc:none", 0.6, false); a != nil || len(notes) != 2 {
		t.Errorf("no signing key: %+v %v", a, notes)
	}
}

func TestJWKSMustStayOnSite(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "jwks_uri": "https://elsewhere.example/keys"})
	}))
	defer srv.Close()
	if _, err := Probe(context.Background(), srv.Client(), srv.URL, nil); err == nil || !strings.Contains(err.Error(), "not on the issuer's site") {
		t.Fatalf("off-site jwks_uri accepted: %v", err)
	}
	if !allowed("accounts.example.com", "keys.example.com", []string{"example.com"}) ||
		allowed("login.example.co.uk", "attacker.co.uk", []string{"example.co.uk"}) ||
		allowed("login.example.com", "example.com.evil.test", nil) {
		t.Fatal("site rule wrong")
	}
	if _, err := Probe(context.Background(), srv.Client(), "http://plain.example", nil); err == nil {
		t.Fatal("plain HTTP accepted")
	}
}
