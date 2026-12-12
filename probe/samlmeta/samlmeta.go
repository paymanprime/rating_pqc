// Package samlmeta reads a SAML 2.0 identity provider's metadata and reports
// the keys its assertions can be signed with, in the scoring profile's terms
// (Stage 5 plan, "Token-signing keys"). It is the SAML counterpart of
// oidcprobe: many enterprise suppliers sign their customers' users in with
// SAML and publish no OpenID configuration.
//
// A SAML relying party trusts the key in metadata directly, so only the key
// matters; the certificate's chain and dates are ignored.
package samlmeta

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/paymanprime/rating_pqc/score"
)

// MaxDoc bounds what is read: federation files can be large; one entity's
// metadata is not.
const MaxDoc = 1 << 20

type keyDescriptor struct {
	Use   string   `xml:"use,attr"`
	Certs []string `xml:"KeyInfo>X509Data>X509Certificate"`
}

type entity struct {
	EntityID string `xml:"entityID,attr"`
	IdP      []struct {
		Keys []keyDescriptor `xml:"KeyDescriptor"`
	} `xml:"IDPSSODescriptor"`
}

// Key is one signing certificate's key.
type Key struct {
	Key     score.Key `json:"key"`
	Subject string    `json:"subject"`
}

// Result is what one entity's metadata gives.
type Result struct {
	EntityID string   `json:"entity_id"`
	Keys     []Key    `json:"keys"`
	Skipped  []string `json:"skipped,omitempty"`
}

// Parse reads metadata that is either one EntityDescriptor or an
// EntitiesDescriptor (a federation file), and returns the identity-provider
// signing keys of entityID. Go's XML decoder neither fetches external
// entities nor expands entities a DOCTYPE declares; a reference to one is an
// error, so a hostile file cannot make it read or expand anything.
func Parse(b []byte, entityID string) (*Result, error) {
	if len(b) > MaxDoc {
		return nil, fmt.Errorf("metadata: larger than %d bytes", MaxDoc)
	}
	var root struct {
		XMLName xml.Name
		entity
		Entities []entity `xml:"EntityDescriptor"`
	}
	if err := xml.Unmarshal(b, &root); err != nil {
		return nil, fmt.Errorf("metadata: %w", err)
	}
	var cands []entity
	switch root.XMLName.Local {
	case "EntityDescriptor":
		cands = []entity{root.entity}
	case "EntitiesDescriptor":
		cands = root.Entities
	default:
		return nil, fmt.Errorf("metadata: root element %q", root.XMLName.Local)
	}
	var e *entity
	for i := range cands {
		if entityID == "" || cands[i].EntityID == entityID {
			if e != nil {
				return nil, errors.New("metadata: more than one entity; name the one to read")
			}
			e = &cands[i]
		}
	}
	if e == nil {
		return nil, fmt.Errorf("metadata: entity %q not found", entityID)
	}
	if len(e.IdP) == 0 {
		return nil, fmt.Errorf("metadata: %s is not an identity provider", e.EntityID)
	}
	r := &Result{EntityID: e.EntityID}
	for _, d := range e.IdP {
		for _, kd := range d.Keys {
			if kd.Use == "encryption" { // no use attribute means both (SAML metadata, 2.4.1.1)
				r.Skipped = append(r.Skipped, "encryption key")
				continue
			}
			for _, c := range kd.Certs {
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c), ""))
				if err != nil {
					r.Skipped = append(r.Skipped, "certificate is not base64")
					continue
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					r.Skipped = append(r.Skipped, "certificate does not parse: "+err.Error())
					continue
				}
				k, err := classify(cert)
				if err != nil {
					r.Skipped = append(r.Skipped, cert.Subject.String()+": "+err.Error())
					continue
				}
				r.Keys = append(r.Keys, Key{Key: k, Subject: cert.Subject.String()})
			}
		}
	}
	return r, nil
}

// Post-quantum key algorithms, by SubjectPublicKeyInfo OID (RFC 9881, RFC 9909).
var pqOIDs = map[string]score.Key{
	"2.16.840.1.101.3.4.3.17": {Alg: "ml-dsa", Param: "ML-DSA-44"},
	"2.16.840.1.101.3.4.3.18": {Alg: "ml-dsa", Param: "ML-DSA-65"},
	"2.16.840.1.101.3.4.3.19": {Alg: "ml-dsa", Param: "ML-DSA-87"},
}

// classify maps a certificate's public key. Go's parser leaves keys it does
// not know unparsed; post-quantum ones are recognised by their OID.
func classify(c *x509.Certificate) (score.Key, error) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return score.Key{Alg: "rsa", Bits: k.N.BitLen()}, nil
	case *ecdsa.PublicKey:
		return score.Key{Alg: "ecdsa", Param: k.Curve.Params().Name}, nil
	case ed25519.PublicKey:
		return score.Key{Alg: "ed25519"}, nil
	}
	var spki struct {
		Alg struct {
			OID asn1.ObjectIdentifier
		}
		Key asn1.BitString
	}
	if rest, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err == nil && len(rest) == 0 {
		if k, ok := pqOIDs[spki.Alg.OID.String()]; ok {
			return k, nil
		}
		return score.Key{}, fmt.Errorf("key algorithm %s has no term in the profile", spki.Alg.OID)
	}
	return score.Key{}, fmt.Errorf("key type %T has no term in the profile", c.PublicKey)
}

// OnDomains reports whether u is an HTTPS URL on one of the supplier's
// domains (the host is a domain or under one).
func OnDomains(u string, domains []string) error {
	pu, err := url.Parse(u)
	if err != nil || pu.Scheme != "https" || pu.Host == "" || pu.User != nil {
		return fmt.Errorf("refusing %q: metadata is read over HTTPS only", u)
	}
	h := strings.TrimSuffix(strings.ToLower(pu.Hostname()), ".")
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(d, "."))
		if d != "" && (h == d || strings.HasSuffix(h, "."+d)) {
			return nil
		}
	}
	return fmt.Errorf("%s is not on the supplier's domains", h)
}

// Fetch reads metadata over HTTPS, at most MaxDoc bytes, from a URL on the
// supplier's own domains. The client must refuse redirects and go through
// the probes' address guard.
func Fetch(ctx context.Context, c *http.Client, u string, domains []string, entityID string) (*Result, error) {
	if err := OnDomains(u, domains); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pqr-probe/0.5 (+https://pqr.example/probing.txt)")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxDoc+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxDoc {
		return nil, fmt.Errorf("%s: larger than %d bytes", u, MaxDoc)
	}
	return Parse(b, entityID)
}

// Asset turns the result into a method 1.1 token-signing asset: every
// signing key, the weakest deciding.
func Asset(r *Result, id string, omega float64, declared bool) (*score.Asset, []string) {
	a := &score.Asset{ID: id, Kind: score.AssetTokenSigning, Omega: omega, Declared: declared}
	for _, k := range r.Keys {
		a.Keys = append(a.Keys, k.Key)
	}
	if len(a.Keys) == 0 {
		return nil, append(append([]string(nil), r.Skipped...), "no signing key the profile can score")
	}
	return a, r.Skipped
}
