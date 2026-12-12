package app

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The signer's identity provider: discovery, a key set with an RSA key, a
// P-256 and a P-384 key, and a key that is not on its curve.
func TestVerifyIDToken(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	e256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	b64 := base64.RawURLEncoding.EncodeToString
	coord := func(k *ecdsa.PublicKey) (string, string) {
		b, _ := k.ECDH()
		raw := b.Bytes()[1:]
		return b64(raw[:len(raw)/2]), b64(raw[len(raw)/2:])
	}
	x256, y256 := coord(&e256.PublicKey)
	x384, y384 := coord(&e384.PublicKey)
	bad := []byte(strings.Repeat("\x01", 32))
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":"%s/auth","token_endpoint":"%s/token","jwks_uri":"%s/keys"}`, srv.URL, srv.URL, srv.URL, srv.URL)
		case "/keys":
			json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
				{"kty": "RSA", "kid": "r", "n": b64(rk.N.Bytes()), "e": "AQAB"},
				{"kty": "EC", "kid": "p256", "crv": "P-256", "x": x256, "y": y256},
				{"kty": "EC", "kid": "p384", "crv": "P-384", "x": x384, "y": y384},
				{"kty": "EC", "kid": "off", "crv": "P-256", "x": b64(bad), "y": b64(bad)},
				{"kty": "EC", "kid": "enc", "use": "enc", "crv": "P-256", "x": x256, "y": y256},
			}})
		}
	}))
	defer srv.Close()
	now := time.Now()
	a := &StaffAuth{Issuer: srv.URL, ClientID: "pqr", Insecure: true, HTTP: srv.Client(), Now: func() time.Time { return now }}
	_, keys, err := a.metadata(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 || keys["off"] != nil || keys["enc"] != nil {
		t.Fatalf("keys %v: want the RSA and two EC keys, not the point off the curve or the encryption key", keys)
	}

	claims := map[string]any{"iss": srv.URL, "aud": "pqr", "exp": now.Add(time.Minute).Unix(), "iat": now.Unix(), "nonce": "n1",
		"email": "c@pqr.example", "amr": []string{"hwk"}}
	token := func(alg, kid string, cl map[string]any) string {
		h, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
		c, _ := json.Marshal(cl)
		in := b64(h) + "." + b64(c)
		var sig []byte
		switch {
		case alg == "RS256":
			d := sha256.Sum256([]byte(in))
			sig, _ = rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, d[:])
		case kid == "p256" || kid == "p384":
			k, d := e256, func() []byte { x := sha256.Sum256([]byte(in)); return x[:] }()
			if alg == "ES384" {
				x := sha512.Sum384([]byte(in))
				d = x[:]
			}
			size := 32
			if kid == "p384" {
				k, size = e384, 48
			}
			r, s, _ := ecdsa.Sign(rand.Reader, k, d)
			sig = append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...)
		}
		return in + "." + b64(sig)
	}
	with := func(k string, v any) map[string]any {
		c := map[string]any{}
		for a, b := range claims {
			c[a] = b
		}
		c[k] = v
		return c
	}
	for _, c := range []struct {
		name, tok string
		ok        bool
	}{
		{"RS256", token("RS256", "r", claims), true},
		{"ES256 on P-256", token("ES256", "p256", claims), true},
		{"ES384 on P-384", token("ES384", "p384", claims), true},
		{"ES256 claimed for the P-384 key", token("ES256", "p384", claims), false},
		{"ES384 claimed for the P-256 key", token("ES384", "p256", claims), false},
		{"alg none", token("none", "r", claims), false},
		{"unknown key", token("RS256", "zz", claims), false},
		{"wrong nonce", token("ES256", "p256", with("nonce", "n2")), false},
		{"wrong audience", token("ES256", "p256", with("aud", "other")), false},
		{"wrong issuer", token("ES256", "p256", with("iss", "https://evil.test")), false},
		{"expired", token("ES256", "p256", with("exp", now.Add(-time.Minute).Unix())), false},
		{"claims changed after signing", tamper(token("ES256", "p256", claims), b64), false},
	} {
		_, err := a.VerifyIDToken(context.Background(), c.tok, "n1")
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v, want ok %v", c.name, err, c.ok)
		}
	}
}

// tamper swaps a token's claims for another address's, keeping the signature.
func tamper(tok string, b64 func([]byte) string) string {
	p := strings.Split(tok, ".")
	c, _ := base64.RawURLEncoding.DecodeString(p[1])
	p[1] = b64([]byte(strings.Replace(string(c), "c@pqr.example", "x@pqr.example", 1)))
	return strings.Join(p, ".")
}
