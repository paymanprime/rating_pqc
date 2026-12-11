// Package acme is a minimal ACME (RFC 8555) client for one job: the scanner
// certificate, renewed daily in the probe account with DNS-01 challenges in the
// scanner zone. One central job avoids twelve hosts racing to write the same
// challenge record. The account key and the certificate key are ECDSA P-384.
package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Let's Encrypt directories.
const (
	LetsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// DNS sets and removes the TXT records for DNS-01 challenges. Names are fully
// qualified with a trailing dot; values are the bare challenge digests.
type DNS interface {
	SetTXT(ctx context.Context, records map[string][]string) error // returns once the change is in sync
	DeleteTXT(ctx context.Context, records map[string][]string) error
}

// Problem is an ACME error document.
type Problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (p *Problem) Error() string { return fmt.Sprintf("acme: %s: %s", p.Type, p.Detail) }

// Client talks to one ACME server with one account key.
type Client struct {
	DirectoryURL string
	HTTP         *http.Client
	Key          *ecdsa.PrivateKey // account key, P-384
	Contact      []string
	Poll         time.Duration // default 3 s
	Propagation  time.Duration // wait after the DNS change is in sync

	dir struct {
		NewNonce   string `json:"newNonce"`
		NewAccount string `json:"newAccount"`
		NewOrder   string `json:"newOrder"`
	}
	kid   string
	nonce string
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// jwk returns the account key as a JWK with members in lexicographic order,
// which is also the RFC 7638 thumbprint input.
func (c *Client) jwk() string {
	x, y := coordinates(&c.Key.PublicKey)
	return fmt.Sprintf(`{"crv":"%s","kty":"EC","x":"%s","y":"%s"}`, c.Key.Curve.Params().Name, b64(x), b64(y))
}

// coordinates returns a public key's fixed-size X and Y from its uncompressed
// encoding, without touching the deprecated big.Int fields.
func coordinates(pub *ecdsa.PublicKey) (x, y []byte) {
	k, err := pub.ECDH()
	if err != nil {
		return nil, nil
	}
	b := k.Bytes() // 0x04 || X || Y
	size := (len(b) - 1) / 2
	return b[1 : 1+size], b[1+size:]
}

// Thumbprint is the RFC 7638 thumbprint of the account key.
func (c *Client) Thumbprint() string {
	h := sha256.Sum256([]byte(c.jwk()))
	return b64(h[:])
}

func (c *Client) alg() (string, crypto.Hash, error) {
	switch c.Key.Curve.Params().Name {
	case "P-384":
		return "ES384", crypto.SHA384, nil
	case "P-256":
		return "ES256", crypto.SHA256, nil
	}
	return "", 0, errors.New("acme: account key must be P-256 or P-384")
}

// sign builds a flattened JWS. payload nil means POST-as-GET (empty payload).
func (c *Client) sign(url string, payload []byte, useJWK bool) ([]byte, error) {
	alg, hash, err := c.alg()
	if err != nil {
		return nil, err
	}
	hdr := fmt.Sprintf(`{"alg":"%s","nonce":"%s","url":"%s",`, alg, c.nonce, url)
	if useJWK {
		hdr += `"jwk":` + c.jwk() + `}`
	} else {
		hdr += `"kid":"` + c.kid + `"}`
	}
	prot, pay := b64([]byte(hdr)), ""
	if payload != nil {
		pay = b64(payload)
	}
	input := []byte(prot + "." + pay)
	var digest []byte
	if hash == crypto.SHA384 {
		d := sha512.Sum384(input)
		digest = d[:]
	} else {
		d := sha256.Sum256(input)
		digest = d[:]
	}
	der, err := ecdsa.SignASN1(rand.Reader, c.Key, digest)
	if err != nil {
		return nil, err
	}
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &rs); err != nil {
		return nil, err
	}
	// JWS wants the fixed-size concatenation R || S (RFC 7518, section 3.4).
	size := (c.Key.Curve.Params().BitSize + 7) / 8
	sig := make([]byte, 2*size)
	rs.R.FillBytes(sig[:size])
	rs.S.FillBytes(sig[size:])
	return json.Marshal(map[string]string{"protected": prot, "payload": pay, "signature": b64(sig)})
}

func (c *Client) init(ctx context.Context) error {
	if c.dir.NewOrder != "" {
		return nil
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.DirectoryURL, nil)
	resp, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("acme: directory: HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&c.dir)
}

func (c *Client) freshNonce(ctx context.Context) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodHead, c.dir.NewNonce, nil)
	resp, err := c.http().Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	c.nonce = resp.Header.Get("Replay-Nonce")
	if c.nonce == "" {
		return errors.New("acme: no nonce")
	}
	return nil
}

// post sends a signed request, retrying once on badNonce.
func (c *Client) post(ctx context.Context, url string, payload []byte, useJWK bool, accept string) (*http.Response, []byte, error) {
	for attempt := 0; attempt < 2; attempt++ {
		if c.nonce == "" {
			if err := c.freshNonce(ctx); err != nil {
				return nil, nil, err
			}
		}
		body, err := c.sign(url, payload, useJWK)
		if err != nil {
			return nil, nil, err
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/jose+json")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := c.http().Do(req)
		if err != nil {
			return nil, nil, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		c.nonce = resp.Header.Get("Replay-Nonce")
		if err != nil {
			return nil, nil, err
		}
		if resp.StatusCode >= 400 {
			p := &Problem{Status: resp.StatusCode}
			_ = json.Unmarshal(b, p)
			if p.Type == "urn:ietf:params:acme:error:badNonce" && attempt == 0 {
				c.nonce = ""
				continue
			}
			return resp, b, p
		}
		return resp, b, nil
	}
	return nil, nil, errors.New("acme: badNonce twice")
}

// Register creates the account, or finds the existing one for this key.
func (c *Client) Register(ctx context.Context) error {
	if err := c.init(ctx); err != nil {
		return err
	}
	p, _ := json.Marshal(map[string]any{"termsOfServiceAgreed": true, "contact": c.Contact})
	resp, _, err := c.post(ctx, c.dir.NewAccount, p, true, "")
	if err != nil {
		return err
	}
	c.kid = resp.Header.Get("Location")
	if c.kid == "" {
		return errors.New("acme: account has no location")
	}
	return nil
}

type order struct {
	Status         string   `json:"status"`
	Authorizations []string `json:"authorizations"`
	Finalize       string   `json:"finalize"`
	Certificate    string   `json:"certificate"`
	Error          *Problem `json:"error"`
}

type authz struct {
	Status     string `json:"status"`
	Identifier struct {
		Value string `json:"value"`
	} `json:"identifier"`
	Challenges []struct {
		Type   string   `json:"type"`
		URL    string   `json:"url"`
		Token  string   `json:"token"`
		Status string   `json:"status"`
		Error  *Problem `json:"error"`
	} `json:"challenges"`
}

// ChallengeValue is the TXT value for a DNS-01 token.
func (c *Client) ChallengeValue(token string) string {
	h := sha256.Sum256([]byte(token + "." + c.Thumbprint()))
	return b64(h[:])
}

func (c *Client) wait(ctx context.Context, resp *http.Response) error {
	d := c.Poll
	if d == 0 {
		d = 3 * time.Second
	}
	if resp != nil {
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 && s < 60 {
			d = time.Duration(s) * time.Second
		}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Obtain orders a certificate for names, answers every authorisation with a
// DNS-01 challenge through dns, finalises with a CSR signed by certKey and
// returns the PEM chain.
func (c *Client) Obtain(ctx context.Context, names []string, certKey crypto.Signer, dns DNS) ([]byte, error) {
	if c.kid == "" {
		if err := c.Register(ctx); err != nil {
			return nil, err
		}
	}
	var ids []map[string]string
	for _, n := range names {
		ids = append(ids, map[string]string{"type": "dns", "value": n})
	}
	p, _ := json.Marshal(map[string]any{"identifiers": ids})
	resp, b, err := c.post(ctx, c.dir.NewOrder, p, false, "")
	if err != nil {
		return nil, err
	}
	orderURL := resp.Header.Get("Location")
	var o order
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, err
	}
	records := map[string][]string{}
	type pending struct{ authz, challenge string }
	var todo []pending
	for _, u := range o.Authorizations {
		_, ab, err := c.post(ctx, u, nil, false, "")
		if err != nil {
			return nil, err
		}
		var a authz
		if err := json.Unmarshal(ab, &a); err != nil {
			return nil, err
		}
		if a.Status == "valid" {
			continue
		}
		found := false
		for _, ch := range a.Challenges {
			if ch.Type == "dns-01" {
				name := "_acme-challenge." + strings.TrimSuffix(a.Identifier.Value, ".") + "."
				records[name] = append(records[name], c.ChallengeValue(ch.Token))
				todo = append(todo, pending{u, ch.URL})
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("acme: no dns-01 challenge for %s", a.Identifier.Value)
		}
	}
	if len(records) > 0 {
		if err := dns.SetTXT(ctx, records); err != nil {
			return nil, err
		}
		defer func() { _ = dns.DeleteTXT(context.WithoutCancel(ctx), records) }()
		if c.Propagation > 0 {
			t := time.NewTimer(c.Propagation)
			select {
			case <-ctx.Done():
				t.Stop()
				return nil, ctx.Err()
			case <-t.C:
			}
		}
	}
	for _, t := range todo {
		if _, _, err := c.post(ctx, t.challenge, []byte("{}"), false, ""); err != nil {
			return nil, err
		}
	}
	for _, t := range todo {
		for {
			r, ab, err := c.post(ctx, t.authz, nil, false, "")
			if err != nil {
				return nil, err
			}
			var a authz
			if err := json.Unmarshal(ab, &a); err != nil {
				return nil, err
			}
			if a.Status == "valid" {
				break
			}
			if a.Status == "invalid" {
				for _, ch := range a.Challenges {
					if ch.Error != nil {
						return nil, fmt.Errorf("acme: %s: %w", a.Identifier.Value, ch.Error)
					}
				}
				return nil, fmt.Errorf("acme: authorisation for %s is invalid", a.Identifier.Value)
			}
			if err := c.wait(ctx, r); err != nil {
				return nil, err
			}
		}
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names}, certKey)
	if err != nil {
		return nil, err
	}
	p, _ = json.Marshal(map[string]string{"csr": b64(csr)})
	r, ob, err := c.post(ctx, o.Finalize, p, false, "")
	if err != nil {
		return nil, err
	}
	for {
		if err := json.Unmarshal(ob, &o); err != nil {
			return nil, err
		}
		if o.Status == "valid" && o.Certificate != "" {
			break
		}
		if o.Status == "invalid" {
			if o.Error != nil {
				return nil, o.Error
			}
			return nil, errors.New("acme: order is invalid")
		}
		if err := c.wait(ctx, r); err != nil {
			return nil, err
		}
		if r, ob, err = c.post(ctx, orderURL, nil, false, ""); err != nil {
			return nil, err
		}
	}
	_, chain, err := c.post(ctx, o.Certificate, nil, false, "application/pem-certificate-chain")
	return chain, err
}
