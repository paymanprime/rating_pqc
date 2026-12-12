// Package oidcprobe reads a supplier's OpenID Connect discovery document and
// key set, and reports the token-signing keys by algorithm and size, in the
// terms the scoring profile uses. It fetches two public documents and nothing else.
package oidcprobe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"

	"github.com/paymanprime/rating_pqc/score"
)

const maxDoc = 256 << 10 // bytes read from either document

// Key is one signing key, mapped to the profile's vocabulary.
type Key struct {
	Kid, Kty, Alg string
	ProfAlg       string // ecdsa, rsa, ed25519, ed448, ml-dsa
	Param         string // P-256, ML-DSA-65, ...
	Bits          int    // RSA modulus size
}

type Result struct {
	Issuer      string
	JWKSURI     string
	SigningAlgs []string // id_token_signing_alg_values_supported
	Keys        []Key
	Skipped     []string // keys not used for signatures, or not understood
}

type discovery struct {
	Issuer  string   `json:"issuer"`
	JWKSURI string   `json:"jwks_uri"`
	Algs    []string `json:"id_token_signing_alg_values_supported"`
}

type jwk struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	Pub string `json:"pub"`
	X   string `json:"x"`
}

// mlDSAPub gives the public-key size of each ML-DSA parameter set (FIPS 204; RFC 9964).
var mlDSAPub = map[string]int{"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}

func get(ctx context.Context, c *http.Client, u string, v any) error {
	pu, err := url.Parse(u)
	if err != nil || pu.Scheme != "https" {
		return fmt.Errorf("refusing non-HTTPS URL %q", u)
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	req.Header.Set("User-Agent", "pqr-probe/0.3 (+https://pqr.example/probing.txt)")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDoc+1))
	if err != nil {
		return err
	}
	if len(b) > maxDoc {
		return fmt.Errorf("%s: larger than %d bytes", u, maxDoc)
	}
	return json.Unmarshal(b, v)
}

// Probe fetches issuer/.well-known/openid-configuration and the key set it names.
// The key set must be on the issuer's host, a subdomain of it, or within one of
// the supplier's registrable domains (from attribution, which uses the Public
// Suffix List), so a discovery document cannot point the probe at a third party.
func Probe(ctx context.Context, c *http.Client, issuer string, domains []string) (*Result, error) {
	var d discovery
	if err := get(ctx, c, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", &d); err != nil {
		return nil, err
	}
	iu, _ := url.Parse(issuer)
	ju, err := url.Parse(d.JWKSURI)
	if err != nil || !allowed(iu.Hostname(), ju.Hostname(), domains) {
		return nil, fmt.Errorf("jwks_uri %q is not on the issuer's site", d.JWKSURI)
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := get(ctx, c, d.JWKSURI, &set); err != nil {
		return nil, err
	}
	r := &Result{Issuer: d.Issuer, JWKSURI: d.JWKSURI, SigningAlgs: d.Algs}
	for _, k := range set.Keys {
		if k.Use == "enc" {
			r.Skipped = append(r.Skipped, k.Kid+": encryption key")
			continue
		}
		key, err := classify(k)
		if err != nil {
			r.Skipped = append(r.Skipped, k.Kid+": "+err.Error())
			continue
		}
		r.Keys = append(r.Keys, key)
	}
	return r, nil
}

func allowed(issuer, host string, domains []string) bool {
	under := func(h, d string) bool { return h == d || strings.HasSuffix(h, "."+d) }
	if under(host, issuer) {
		return true
	}
	for _, d := range domains {
		if under(issuer, d) && under(host, d) {
			return true
		}
	}
	return false
}

func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func classify(k jwk) (Key, error) {
	out := Key{Kid: k.Kid, Kty: k.Kty, Alg: k.Alg}
	switch k.Kty {
	case "RSA":
		n, err := b64(k.N)
		if err != nil || len(n) == 0 {
			return out, errors.New("bad RSA modulus")
		}
		out.ProfAlg, out.Bits = "rsa", new(big.Int).SetBytes(n).BitLen()
	case "EC":
		switch k.Crv {
		case "P-256", "P-384", "P-521":
			out.ProfAlg, out.Param = "ecdsa", k.Crv
		default:
			return out, fmt.Errorf("curve %q", k.Crv)
		}
	case "OKP":
		switch k.Crv {
		case "Ed25519":
			out.ProfAlg = "ed25519"
		case "Ed448":
			out.ProfAlg = "ed448"
		default:
			return out, fmt.Errorf("OKP curve %q is not a signature curve", k.Crv)
		}
	case "AKP": // RFC 9964: the algorithm is named in "alg"; the size of "pub" must match it
		want, ok := mlDSAPub[k.Alg]
		if !ok {
			return out, fmt.Errorf("AKP algorithm %q", k.Alg)
		}
		pub, err := b64(k.Pub)
		if err != nil || len(pub) != want {
			return out, fmt.Errorf("%s public key is %d bytes, want %d", k.Alg, len(pub), want)
		}
		out.ProfAlg, out.Param = "ml-dsa", k.Alg
	default:
		return out, fmt.Errorf("key type %q", k.Kty)
	}
	return out, nil
}

// Asset turns a key set into a method 1.1 token-signing asset (Stage 5 plan,
// "Token-signing keys"). Every signing key in the set can sign a token a
// relying party accepts, so all are listed and the weakest decides. A set
// with no key the profile can score yields no asset.
func Asset(r *Result, id string, omega float64, declared bool) (*score.Asset, []string) {
	a := &score.Asset{ID: id, Kind: score.AssetTokenSigning, Omega: omega, Declared: declared}
	for _, k := range r.Keys {
		a.Keys = append(a.Keys, score.Key{Alg: k.ProfAlg, Param: k.Param, Bits: k.Bits})
	}
	if len(a.Keys) == 0 {
		return nil, append(append([]string(nil), r.Skipped...), "no signing key the profile can score")
	}
	return a, r.Skipped
}
