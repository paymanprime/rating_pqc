// Package ourcbom writes the CBOM of our own public endpoints in our
// endpoint profile (Stage 4 plan, "Our CBOM": "if our own CBOM is not E3,
// nobody else's will be"), from what each endpoint serves now, and checks
// it with our own verifier against monitoring's observation. It runs at
// release and after every certificate renewal.
package ourcbom

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/pki/keyclass"
)

// Endpoint is what one of our endpoints serves.
type Endpoint struct {
	Name   string   // host:port
	Groups []string // the TLS groups it accepts, by IANA name, ours first
	Chain  []*x509.Certificate
}

// Groups is what our listeners accept (probe/tlsconfig.ServerCurves), by
// the names the verifier uses.
var Groups = []string{"SecP384r1MLKEM1024", "X25519MLKEM768", "SecP256r1MLKEM768", "X25519", "P-384", "P-256"}

// Fetch dials an endpoint and records the chain it serves.
func Fetch(ctx context.Context, hostport string, groups []string) (*Endpoint, error) {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13}}
	c, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return &Endpoint{Name: hostport, Groups: groups, Chain: c.(*tls.Conn).ConnectionState().PeerCertificates}, nil
}

type m = map[string]any

func algorithm(ref, name, prim, family, param, curve string) m {
	a := m{"primitive": prim}
	if family != "" {
		a["algorithmFamily"] = family
	}
	if param != "" {
		a["parameterSetIdentifier"] = param
	}
	if curve != "" {
		a["ellipticCurve"] = curve
	}
	return m{"type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": m{"assetType": "algorithm", "algorithmProperties": a}}
}

// groupAssets returns the components and dependencies naming a TLS group.
func groupAssets(g string) (ref string, comps []m, deps []m) {
	switch g {
	case "X25519":
		return "alg/x25519", []m{algorithm("alg/x25519", "X25519", "key-agree", "ECDH", "", "other/Curve25519")}, nil
	case "P-256":
		return "alg/p256", []m{algorithm("alg/p256", "secp256r1", "key-agree", "ECDH", "", "nist/P-256")}, nil
	case "P-384":
		return "alg/p384", []m{algorithm("alg/p384", "secp384r1", "key-agree", "ECDH", "", "nist/P-384")}, nil
	}
	parts := map[string][2]string{
		"X25519MLKEM768":     {"768", "X25519"},
		"SecP256r1MLKEM768":  {"768", "P-256"},
		"SecP384r1MLKEM1024": {"1024", "P-384"},
	}[g]
	kem := "alg/mlkem" + parts[0]
	cref, ccomps, _ := groupAssets(parts[1])
	ref = "alg/" + strings.ToLower(g)
	comps = append([]m{algorithm(kem, "ML-KEM-"+parts[0], "kem", "ML-KEM", parts[0], ""),
		{"type": "cryptographic-asset", "bom-ref": ref, "name": g, "cryptoProperties": m{"assetType": "algorithm", "algorithmProperties": m{"primitive": "combiner"}}}},
		ccomps...)
	return ref, comps, []m{{"ref": ref, "dependsOn": []string{kem, cref}}}
}

// Build writes the CBOM (CycloneDX 1.7, our endpoint profile).
func Build(product, version string, eps []Endpoint, now time.Time) ([]byte, error) {
	seen := map[string]bool{}
	var comps, deps []m
	add := func(cs []m, ds []m) {
		for _, c := range cs {
			if r := c["bom-ref"].(string); !seen[r] {
				seen[r] = true
				comps = append(comps, c)
			}
		}
		for _, d := range ds {
			if r := "dep:" + d["ref"].(string); !seen[r] {
				seen[r] = true
				deps = append(deps, d)
			}
		}
	}
	for i, e := range eps {
		if len(e.Chain) == 0 || len(e.Groups) == 0 {
			return nil, fmt.Errorf("ourcbom: %s: no chain or no groups", e.Name)
		}
		var related []m
		for _, g := range e.Groups {
			ref, cs, ds := groupAssets(g)
			if ref == "" {
				return nil, fmt.Errorf("ourcbom: %s: unknown group %s", e.Name, g)
			}
			add(cs, ds)
			related = append(related, m{"type": "algorithm", "ref": ref})
		}
		for j, c := range e.Chain {
			h := sha256.Sum256(c.Raw)
			ref := fmt.Sprintf("cert/%d-%d", i, j)
			add([]m{{"type": "cryptographic-asset", "bom-ref": ref, "name": c.Subject.CommonName,
				"properties": []m{{"name": "pqr:key", "value": keyclass.OfCert(c)}},
				"cryptoProperties": m{"assetType": "certificate", "certificateProperties": m{
					"subjectName": c.Subject.String(), "issuerName": c.Issuer.String(),
					"notValidBefore": c.NotBefore.UTC().Format(time.RFC3339), "notValidAfter": c.NotAfter.UTC().Format(time.RFC3339),
					"fingerprint": m{"alg": "SHA-256", "content": hex.EncodeToString(h[:])}}}}}, nil)
			related = append(related, m{"type": "certificate", "ref": ref})
		}
		add([]m{{"type": "cryptographic-asset", "bom-ref": fmt.Sprintf("proto/%d", i), "name": "TLSv1.3",
			"properties":       []m{{"name": "pqr:endpoint", "value": e.Name}},
			"cryptoProperties": m{"assetType": "protocol", "protocolProperties": m{"type": "tls", "version": "1.3", "relatedCryptographicAssets": related}}}}, nil)
	}
	sort.SliceStable(deps, func(i, j int) bool { return deps[i]["ref"].(string) < deps[j]["ref"].(string) })
	doc := m{"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
		"metadata":   m{"timestamp": now.UTC().Format(time.RFC3339), "component": m{"type": "application", "name": product, "version": version}},
		"components": comps, "dependencies": deps}
	return json.MarshalIndent(doc, "", " ")
}
