// Package cbom checks a supplier's CycloneDX 1.6 or 1.7 cryptography bill of
// materials against what our probes observed, and decides whether it earns
// grade E3. The document must first be valid against the official CycloneDX
// schema for its version (package schema; each error is a finding of kind
// "schema"); this package then checks content.
//
// Endpoint profile. A CBOM states what one external endpoint does with a
// protocol component (assetType "protocol") carrying the property
// "pqr:endpoint" = "host:port". The key-establishment algorithms and
// certificates it uses are linked from that component, by
// relatedCryptographicAssets (1.7), cryptoRefArray (1.6) or cipher-suite
// algorithm references. Neither version has a field for TLS groups, so a
// group is read from the algorithm's name, or from its family, parameter set
// and curve, or from a combiner's two parts.
package cbom

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/paymanprime/rating_pqc/verify/cbom/schema"
)

// Observed is what monitoring saw on one endpoint.
type Observed struct {
	Endpoint   string   // host:port
	Protocol   string   // tls or ssh
	Groups     []string // TLS: groups P2 found supported; SSH: key-exchange methods offered
	CertSHA256 []string // hex SHA-256 of each certificate in the chain served
}

type Finding struct {
	Kind     string // schema, problem, contradiction, omission
	Endpoint string
	Detail   string
}

type Result struct {
	Spec, Product, Version string
	Matched                []string // endpoints present in both the CBOM and observations
	Findings               []Finding
	E3                     bool
}

type hash struct{ Alg, Content string }
type ref struct{ Ref string }
type component struct {
	Type       string `json:"type"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	BomRef     string `json:"bom-ref"`
	Hashes     []hash `json:"hashes"`
	Properties []struct{ Name, Value string }
	Crypto     *struct {
		AssetType string `json:"assetType"`
		Alg       *struct {
			Primitive     string `json:"primitive"`
			Family        string `json:"algorithmFamily"`
			ParamSet      string `json:"parameterSetIdentifier"`
			Curve         string `json:"curve"`
			EllipticCurve string `json:"ellipticCurve"`
		} `json:"algorithmProperties"`
		Cert *struct {
			Fingerprint *hash `json:"fingerprint"`
			Related     []ref `json:"relatedCryptographicAssets"`
		} `json:"certificateProperties"`
		Proto *struct {
			Type         string   `json:"type"`
			Version      string   `json:"version"`
			CryptoRefs   []string `json:"cryptoRefArray"`
			Related      []ref    `json:"relatedCryptographicAssets"`
			CipherSuites []struct {
				Algorithms []string `json:"algorithms"`
			} `json:"cipherSuites"`
		} `json:"protocolProperties"`
	} `json:"cryptoProperties"`
	Components []component `json:"components"`
}
type bom struct {
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
	BomFormat   string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Metadata    *struct {
		Component *component `json:"component"`
	} `json:"metadata"`
	Components []component `json:"components"`
}

func norm(s string) string {
	return strings.NewReplacer("-", "", "_", "", " ", "", "/", "").Replace(strings.ToLower(s))
}

// tlsGroups maps normalised names, including common aliases, to IANA group names.
var tlsGroups = map[string]string{}

func init() {
	for name, aliases := range map[string][]string{
		"X25519MLKEM768": nil, "SecP256r1MLKEM768": nil, "SecP384r1MLKEM1024": nil,
		"MLKEM768": {"ML-KEM-768"}, "MLKEM1024": {"ML-KEM-1024"}, "X25519": {"x25519", "curve25519"},
		"P-256": {"secp256r1", "prime256v1"}, "P-384": {"secp384r1"}, "P-521": {"secp521r1"},
		"ffdhe2048": nil, "ffdhe3072": nil, "ffdhe4096": nil, "X448": {"x448"},
	} {
		tlsGroups[norm(name)] = name
		for _, a := range aliases {
			tlsGroups[norm(a)] = name
		}
	}
}

func curveGroup(c string) string {
	switch norm(c) {
	case norm("other/Curve25519"), "curve25519", "x25519":
		return "X25519"
	case norm("nist/P-256"), "p256", "secp256r1":
		return "P-256"
	case norm("nist/P-384"), "p384", "secp384r1":
		return "P-384"
	case norm("nist/P-521"), "p521", "secp521r1":
		return "P-521"
	}
	return ""
}

// group reads one key-establishment asset as a TLS group, or "" if it is not one.
// A combiner's parts come from the dependency graph.
func group(c *component, byRef map[string]*component, deps map[string][]string) string {
	if g, ok := tlsGroups[norm(c.Name)]; ok {
		return g
	}
	a := c.Crypto.Alg
	fam := norm(a.Family)
	if fam == "" {
		fam = norm(c.Name)
	}
	switch {
	case strings.HasPrefix(fam, "mlkem"):
		switch a.ParamSet {
		case "768":
			return "MLKEM768"
		case "1024":
			return "MLKEM1024"
		}
	case strings.HasPrefix(fam, "ecdh"):
		return curveGroup(a.EllipticCurve + a.Curve)
	case a.Primitive == "combiner":
		var parts []string
		for _, r := range deps[c.BomRef] {
			if p := byRef[r]; p != nil && p.Crypto != nil && p.Crypto.Alg != nil && p.Crypto.Alg.Primitive != "combiner" {
				parts = append(parts, group(p, byRef, deps))
			}
		}
		sort.Strings(parts)
		switch strings.Join(parts, "+") {
		case "MLKEM768+X25519":
			return "X25519MLKEM768"
		case "MLKEM768+P-256":
			return "SecP256r1MLKEM768"
		case "MLKEM1024+P-384":
			return "SecP384r1MLKEM1024"
		}
	}
	return ""
}

func flatten(cs []component, out *[]*component) {
	for i := range cs {
		*out = append(*out, &cs[i])
		flatten(cs[i].Components, out)
	}
}

func set(xs []string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// Verify checks a CBOM against observations.
func Verify(raw []byte, obs []Observed) (*Result, error) {
	var b bom
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("cbom: %w", err)
	}
	if b.BomFormat != "CycloneDX" || (b.SpecVersion != "1.6" && b.SpecVersion != "1.7") {
		return nil, fmt.Errorf("cbom: CycloneDX 1.6 or 1.7 required, got %q %q", b.BomFormat, b.SpecVersion)
	}
	r := &Result{Spec: b.SpecVersion}
	add := func(kind, ep, f string, a ...any) {
		r.Findings = append(r.Findings, Finding{Kind: kind, Endpoint: ep, Detail: fmt.Sprintf(f, a...)})
	}
	file, _ := schema.ForSpec(b.SpecVersion)
	serrs, err := schema.Validate(file, raw)
	if err != nil {
		return nil, fmt.Errorf("cbom: %w", err)
	}
	for _, e := range serrs {
		add("schema", "", "%s", e.String())
	}
	if b.Metadata == nil || b.Metadata.Component == nil || b.Metadata.Component.Version == "" {
		add("problem", "", "no product and version in metadata.component")
	} else {
		r.Product, r.Version = b.Metadata.Component.Name, b.Metadata.Component.Version
	}
	var all []*component
	flatten(b.Components, &all)
	deps := map[string][]string{}
	for _, d := range b.Dependencies {
		deps[d.Ref] = append(deps[d.Ref], d.DependsOn...)
	}
	byRef := map[string]*component{}
	for _, c := range all {
		if c.BomRef != "" {
			byRef[c.BomRef] = c
		}
	}
	// Algorithm assets must say enough to be judged at parameter level.
	for _, c := range all {
		if c.Type != "cryptographic-asset" || c.Crypto == nil || c.Crypto.AssetType != "algorithm" || c.Crypto.Alg == nil {
			continue
		}
		a, fam := c.Crypto.Alg, norm(c.Crypto.Alg.Family+" "+c.Name)
		if a.Primitive == "" {
			add("problem", "", "algorithm %q has no primitive", c.Name)
		}
		needsParam := strings.Contains(fam, "mlkem") || strings.Contains(fam, "mldsa") || strings.Contains(fam, "slhdsa") || strings.HasPrefix(fam, "rsa")
		needsCurve := strings.HasPrefix(fam, "ecdh") || strings.HasPrefix(fam, "ecdsa") || strings.HasPrefix(fam, "eddsa")
		if needsParam && a.ParamSet == "" && group(c, byRef, deps) == "" {
			add("problem", "", "algorithm %q has no parameter set", c.Name)
		}
		if needsCurve && a.Curve == "" && a.EllipticCurve == "" && group(c, byRef, deps) == "" {
			add("problem", "", "algorithm %q has no curve", c.Name)
		}
	}
	// Endpoints.
	protos := map[string]*component{}
	for _, c := range all {
		if c.Crypto == nil || c.Crypto.AssetType != "protocol" || c.Crypto.Proto == nil {
			continue
		}
		for _, p := range c.Properties {
			if p.Name == "pqr:endpoint" {
				protos[p.Value] = c
			}
		}
	}
	for _, o := range obs {
		pc := protos[o.Endpoint]
		if pc == nil {
			add("omission", o.Endpoint, "endpoint not described in the CBOM")
			continue
		}
		if pc.Crypto.Proto.Type != o.Protocol {
			add("contradiction", o.Endpoint, "CBOM says %s, observed %s", pc.Crypto.Proto.Type, o.Protocol)
			continue
		}
		r.Matched = append(r.Matched, o.Endpoint)
		var refs []string
		refs = append(refs, pc.Crypto.Proto.CryptoRefs...)
		for _, x := range pc.Crypto.Proto.Related {
			refs = append(refs, x.Ref)
		}
		for _, cs := range pc.Crypto.Proto.CipherSuites {
			refs = append(refs, cs.Algorithms...)
		}
		claimed, certs := map[string]bool{}, map[string]bool{}
		for _, x := range refs {
			c := byRef[x]
			if c == nil {
				add("problem", o.Endpoint, "reference %q not found", x)
				continue
			}
			if c.Crypto == nil {
				continue
			}
			switch c.Crypto.AssetType {
			case "algorithm":
				if c.Crypto.Alg == nil || (c.Crypto.Alg.Primitive != "kem" && c.Crypto.Alg.Primitive != "key-agree" && c.Crypto.Alg.Primitive != "combiner") {
					continue
				}
				if o.Protocol == "ssh" {
					claimed[c.Name] = true
				} else if g := group(c, byRef, deps); g != "" {
					claimed[g] = true
				} else {
					add("problem", o.Endpoint, "key establishment %q cannot be read as a TLS group", c.Name)
				}
			case "certificate":
				var fp string
				if c.Crypto.Cert != nil && c.Crypto.Cert.Fingerprint != nil && norm(c.Crypto.Cert.Fingerprint.Alg) == "sha256" {
					fp = c.Crypto.Cert.Fingerprint.Content
				}
				for _, h := range c.Hashes { // 1.6 has no certificate fingerprint field
					if fp == "" && norm(h.Alg) == "sha256" {
						fp = h.Content
					}
				}
				if fp == "" {
					add("problem", o.Endpoint, "certificate %q has no SHA-256 fingerprint", c.Name)
				} else {
					certs[strings.ToLower(fp)] = true
				}
			}
		}
		seen, served := set(o.Groups), set(o.CertSHA256)
		for g := range claimed {
			if !seen[g] {
				add("contradiction", o.Endpoint, "claims %s; not observed", g)
			}
		}
		for g := range seen {
			if !claimed[g] {
				add("omission", o.Endpoint, "observed %s; not in the CBOM", g)
			}
		}
		for fp := range certs {
			if !served[fp] {
				add("contradiction", o.Endpoint, "lists certificate %s...; not served", fp[:min(16, len(fp))])
			}
		}
		if len(certs) == 0 && len(o.CertSHA256) > 0 {
			add("omission", o.Endpoint, "no certificates listed")
		}
	}
	sort.Slice(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		return a.Kind+a.Endpoint+a.Detail < b.Kind+b.Endpoint+b.Detail
	})
	r.E3 = len(r.Matched) > 0
	for _, f := range r.Findings {
		if f.Kind != "omission" {
			r.E3 = false
		}
	}
	return r, nil
}
