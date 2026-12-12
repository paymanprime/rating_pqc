package monitor

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/probe/sshprobe"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
	"github.com/paymanprime/rating_pqc/score"
)

// Obs is what ingest keeps of one observation.
type Obs struct {
	// Class is what majorities and changes are judged on; empty for probes
	// that do not set an endpoint's state (P1b, P1c, P4, P2, P6).
	Class   string      `json:"class,omitempty"`
	Summary string      `json:"summary"`
	KEX     *score.KEX  `json:"kex,omitempty"`
	Chain   []score.Key `json:"chain,omitempty"`
	// Facts the engine does not read yet but people do: mail, DNSSEC and
	// identity-provider findings, P4's hybrid support, P2's group support.
	Facts map[string]any `json:"facts,omitempty"`
}

// Failed reports a class that records a failure rather than a configuration.
func Failed(class string) bool { return strings.HasPrefix(class, "failed:") }

var pqGroups = map[hello.Group]string{
	hello.X25519MLKEM768: "hybrid", hello.SecP256r1MLKEM768: "hybrid", hello.SecP384r1MLKEM1024: "hybrid",
	hello.X25519Kyber768D00: "hybrid", hello.MLKEM768: "pq", hello.MLKEM1024: "pq",
}

// KexClass is hybrid, pq or classical for a TLS group.
func KexClass(g hello.Group) string {
	if c, ok := pqGroups[g]; ok {
		return c
	}
	return "classical"
}

func failure(outcome string) string {
	switch outcome {
	case tlsprobe.ConnectTimeout, tlsprobe.Refused, tlsprobe.Reset, tlsprobe.DNSFailed, probemsg.OutcomeUnreachable, tlsprobe.HandshakeTimeout:
		return "failed:unreachable"
	case tlsprobe.GuardRefused, tlsprobe.Denylisted:
		return "failed:not_probed"
	}
	return "failed:" + outcome
}

// Summarize turns one job's observation into what ingest stores. certs maps
// the result's certificate hashes to their DER.
func Summarize(o probemsg.MonObs, certs map[string][]byte) Obs {
	switch o.Probe {
	case "P1a":
		return summarizeTLS("tls", o, certs)
	case probemsg.ProbeMX:
		if o.Outcome == probemsg.OutcomeNoStartTLS {
			return Obs{Class: "smtp|no_starttls", Summary: "no STARTTLS", Facts: map[string]any{"mail": o.Mail}}
		}
		if o.Outcome == probemsg.OutcomeInjection {
			return Obs{Class: "failed:injection", Summary: "sent data after STARTTLS's 220; probe stopped"}
		}
		ob := summarizeTLS("smtp", o, certs)
		if o.Mail != nil {
			ob.Facts = map[string]any{"mail": o.Mail}
			if o.TLS != nil && o.TLS.HRR {
				ob.Facts["retry"] = true
				ob.Summary += ", after a HelloRetryRequest"
			}
		}
		return ob
	case probemsg.ProbeSSH:
		return summarizeSSH(o)
	case probemsg.ProbeDNSKEY:
		return summarizeDNSKEY(o)
	case probemsg.ProbeOIDC:
		return summarizeOIDC(o)
	case probemsg.ProbeSAML:
		return summarizeSAML(o)
	case probemsg.ProbeMTC:
		return summarizeMTC(o)
	case codecprobe.JobP4:
		return Obs{Summary: "P4", Facts: map[string]any{"pq_supported": P4Supports(o.Codec), "p4": P4Answers(o.Codec)}}
	case codecprobe.JobP2:
		f := map[string]any{}
		for _, s := range o.P2 {
			f[hello.Group(s.Group).String()] = s.Support
		}
		return Obs{Summary: "P2 " + o.Arg, Facts: map[string]any{"p2": f}}
	}
	if o.TLS != nil {
		return Obs{Summary: tlsLine(o.TLS.Result)}
	}
	return Obs{Summary: o.Probe + " " + o.Outcome}
}

func tlsLine(r tlsprobe.Result) string {
	v := map[uint16]string{0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0"}[r.Version]
	if r.Outcome != tlsprobe.OK {
		return "no handshake: " + strings.ReplaceAll(r.Outcome, "_", " ")
	}
	return hello.Group(r.CurveID).String() + ", " + v
}

func summarizeTLS(proto string, o probemsg.MonObs, certs map[string][]byte) Obs {
	if o.TLS == nil || o.Outcome != tlsprobe.OK || o.TLS.Outcome != tlsprobe.OK {
		out := o.Outcome
		if o.TLS != nil && o.TLS.Outcome != tlsprobe.OK {
			out = o.TLS.Outcome
		}
		return Obs{Class: failure(out), Summary: "no handshake: " + strings.ReplaceAll(out, "_", " ")}
	}
	ob := TLSObs(proto, hello.Group(o.TLS.CurveID), tlsLine(o.TLS.Result), ChainKeys(o.TLS.Chain, certs))
	if len(o.TLS.Chain) > 0 {
		// The certificates' SHA-256, as sent: a CBOM's fingerprints are checked against them (Stage 4).
		if ob.Facts == nil {
			ob.Facts = map[string]any{}
		}
		ob.Facts["chain_sha256"] = o.TLS.Chain
	}
	if o.TLS.RecordDigest != "" {
		// A recorded handshake (a dispute's re-measurement): records/r1/<digest>.json.
		if ob.Facts == nil {
			ob.Facts = map[string]any{}
		}
		ob.Facts["record"] = o.TLS.RecordDigest
	}
	return ob
}

// TLSObs is the observation of a TLS handshake that chose group g and sent
// chain: what monitoring records, and what a signed handshake from inside a
// supplier's network (Stage 4, E4) records for an endpoint we cannot reach.
func TLSObs(proto string, g hello.Group, line string, chain []score.Key) Obs {
	keys := make([]string, len(chain))
	for i, k := range chain {
		keys[i] = keyName(k)
	}
	ob := Obs{
		Class:   proto + "|" + KexClass(g) + ":" + g.String() + "|" + strings.Join(keys, ">"),
		Summary: line,
		KEX:     &score.KEX{Protocol: "tls", Group: g.String()},
		Chain:   chain,
	}
	if len(chain) > 0 {
		ob.Summary += ", " + keyName(chain[0]) + " certificate"
	}
	return ob
}

func keyName(k score.Key) string {
	s := k.Alg
	if k.Param != "" {
		s += " " + k.Param
	}
	if k.Bits > 0 {
		s += fmt.Sprintf(" %d", k.Bits)
	}
	return s
}

// OIDs of post-quantum signature keys Go's x509 does not parse (FIPS 204 and 205).
var pqKeyOIDs = map[string]score.Key{
	"2.16.840.1.101.3.4.3.17": {Alg: "ml-dsa", Param: "ML-DSA-44"},
	"2.16.840.1.101.3.4.3.18": {Alg: "ml-dsa", Param: "ML-DSA-65"},
	"2.16.840.1.101.3.4.3.19": {Alg: "ml-dsa", Param: "ML-DSA-87"},
}

func init() {
	for i := 20; i <= 31; i++ { // SLH-DSA parameter sets
		pqKeyOIDs[fmt.Sprintf("2.16.840.1.101.3.4.3.%d", i)] = score.Key{Alg: "slh-dsa"}
	}
}

// ChainKeys reads the signature keys of a chain as sent, leaf first.
func ChainKeys(hashes []string, certs map[string][]byte) []score.Key {
	var cs []*x509.Certificate
	for _, h := range hashes {
		der, ok := certs[h]
		if !ok {
			continue
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		cs = append(cs, c)
	}
	return KeysOf(cs)
}

// KeysOf reads the signature keys of parsed certificates, in order.
func KeysOf(cs []*x509.Certificate) []score.Key {
	var out []score.Key
	for _, c := range cs {
		k := score.Key{CA: c.IsCA}
		switch c.SignatureAlgorithm {
		case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
			k.SHA1 = true
		}
		switch c.PublicKeyAlgorithm {
		case x509.ECDSA:
			k.Alg = "ecdsa"
			if pk, ok := c.PublicKey.(*ecdsa.PublicKey); ok {
				k.Param = pk.Curve.Params().Name
			}
		case x509.RSA:
			k.Alg = "rsa"
			if pk, ok := c.PublicKey.(interface{ Size() int }); ok {
				k.Bits = pk.Size() * 8
			}
		case x509.Ed25519:
			k.Alg = "ed25519"
		case x509.DSA:
			k.Alg = "dsa"
		default:
			var spki struct {
				Algo struct {
					OID asn1.ObjectIdentifier
				}
			}
			if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err == nil {
				if pq, ok := pqKeyOIDs[spki.Algo.OID.String()]; ok {
					k.Alg, k.Param = pq.Alg, pq.Param
				}
			}
			if k.Alg == "" {
				k.Alg = "unknown"
			}
		}
		out = append(out, k)
	}
	return out
}

func summarizeSSH(o probemsg.MonObs) Obs {
	if o.SSH == nil || len(o.SSH.Offer.Kex) == 0 {
		return Obs{Class: failure(o.Outcome), Summary: "no SSH offer: " + strings.ReplaceAll(o.Outcome, "_", " ")}
	}
	keyType, bits := "", 0
	if o.SSH.Key != nil {
		keyType, bits = o.SSH.Key.Type, o.SSH.Key.Bits
	}
	return SSHObs(o.SSH.Offer.Kex, o.SSH.Offer.Strict, keyType, bits, o.SSH.ServerVersion)
}

// SSHObs is the observation of an SSH server's key-exchange offer and host
// key: from our probe, or from the signed offer in a Stage 4 record.
func SSHObs(kex []string, strict bool, keyType string, bits int, server string) Obs {
	offered := sshprobe.Methods(kex)
	key := "no host key"
	if keyType != "" {
		key = keyType
		if bits > 0 {
			key += fmt.Sprintf(" %d", bits)
		}
	}
	first := ""
	if len(offered) > 0 {
		first = offered[0]
	}
	return Obs{
		Class:   "ssh|" + strings.Join(offered, ",") + "|" + key,
		Summary: first + " first of " + fmt.Sprint(len(offered)) + " methods; " + key,
		KEX:     &score.KEX{Protocol: "ssh", Offered: offered},
		Facts:   map[string]any{"strict_kex": strict, "server": server},
	}
}

var dnssecAlg = map[uint8]string{5: "RSA/SHA-1", 7: "RSA/SHA-1-NSEC3", 8: "RSA/SHA-256", 10: "RSA/SHA-512", 13: "ECDSA P-256", 14: "ECDSA P-384", 15: "Ed25519", 16: "Ed448"}

func summarizeDNSKEY(o probemsg.MonObs) Obs {
	if o.DNSKEY == nil {
		return Obs{Class: failure(o.Outcome), Summary: "no DNSKEY answer: " + o.Error}
	}
	set := map[string]bool{}
	for _, k := range o.DNSKEY.Keys {
		n := dnssecAlg[k.Algorithm]
		if n == "" {
			n = fmt.Sprintf("algorithm %d", k.Algorithm)
		}
		set[n] = true
	}
	var algs []string
	for a := range set {
		algs = append(algs, a)
	}
	sort.Strings(algs)
	signed := "unsigned"
	if len(algs) > 0 {
		signed = strings.Join(algs, ", ")
	}
	if len(algs) > 0 && !o.DNSKEY.Validated {
		signed += " (not validated)"
	}
	return Obs{Class: "dnssec|" + signed, Summary: "DNSSEC: " + signed, Facts: map[string]any{"dnskey": o.DNSKEY}}
}

func summarizeOIDC(o probemsg.MonObs) Obs {
	if o.OIDC == nil {
		if o.Outcome == probemsg.OutcomeNoDiscovery {
			ob := Obs{Class: "oidc|none", Summary: "no OpenID Connect discovery"}
			if o.IDP != nil && len(o.IDP.Candidates) > 0 {
				// Stage 5: where the sign-in page leads; ingest records the
				// providers for monitoring, which reads them as targets of their own.
				ob.Facts = map[string]any{"idp": o.IDP}
				ob.Summary += fmt.Sprintf("; the sign-in page leads to %d identity provider(s)", len(o.IDP.Candidates))
			}
			return ob
		}
		return Obs{Class: failure(o.Outcome), Summary: "identity provider: " + o.Error}
	}
	set := map[string]bool{}
	for _, k := range o.OIDC.Keys {
		n := k.ProfAlg
		if k.Param != "" {
			n += " " + k.Param
		}
		if k.Bits > 0 {
			n += fmt.Sprintf(" %d", k.Bits)
		}
		set[n] = true
	}
	var keys []string
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return Obs{Class: "oidc|" + strings.Join(keys, ","), Summary: "signing keys: " + strings.Join(keys, ", "), Facts: map[string]any{"oidc": o.OIDC}}
}

// summarizeSAML: as an OpenID key set, the SAML metadata's signing keys.
func summarizeSAML(o probemsg.MonObs) Obs {
	if o.SAML == nil {
		return Obs{Class: failure(o.Outcome), Summary: "SAML metadata: " + o.Error}
	}
	set := map[string]bool{}
	for _, k := range o.SAML.Keys {
		n := k.Key.Alg
		if k.Key.Param != "" {
			n += " " + k.Key.Param
		}
		if k.Key.Bits > 0 {
			n += fmt.Sprintf(" %d", k.Key.Bits)
		}
		set[n] = true
	}
	var keys []string
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return Obs{Class: "saml|none", Summary: "SAML metadata without a signing key the profile can score", Facts: map[string]any{"saml": o.SAML}}
	}
	return Obs{Class: "saml|" + strings.Join(keys, ","), Summary: "SAML signing keys: " + strings.Join(keys, ", "), Facts: map[string]any{"saml": o.SAML}}
}

// summarizeMTC: a finding, not a state. The weekly detection is kept as an
// observation; ratings read the latest one (method 1.1, MTCAVAILABLE).
func summarizeMTC(o probemsg.MonObs) Obs {
	switch {
	case o.MTC == nil:
		return Obs{Summary: "MTC detection: " + strings.ReplaceAll(o.Outcome, "_", " ")}
	case o.MTC.Found():
		return Obs{Summary: fmt.Sprintf("serves a Merkle Tree Certificate (trust anchor %s, log %d, index %d)", o.MTC.Requested, o.MTC.Leaf.LogNumber, o.MTC.Leaf.Index),
			Facts: map[string]any{"mtc": o.MTC}}
	case o.MTC.MTCCA != "":
		return Obs{Summary: "lists an MTC CA's trust anchor but served no MTC", Facts: map[string]any{"mtc": o.MTC}}
	case len(o.MTC.Available) > 0:
		return Obs{Summary: fmt.Sprintf("lists %d trust anchors, none an MTC CA's", len(o.MTC.Available)), Facts: map[string]any{"mtc": o.MTC}}
	}
	return Obs{Summary: "no trust anchors listed; no MTC", Facts: map[string]any{"mtc": o.MTC}}
}

// P4Answers is each P4 hello's answer (policy.Answer's string form), for the
// configuration verifier (Stage 4, E3) to compare with a prediction.
func P4Answers(obs []codecprobe.Observation) map[string]string {
	out := map[string]string{}
	for i := range obs {
		switch obs[i].Probe {
		case codecprobe.H1, codecprobe.H2, codecprobe.H3, codecprobe.H4:
			out[strings.TrimPrefix(obs[i].Probe, "P4-")] = codecprobe.AnswerOf(&obs[i]).String()
		}
	}
	return out
}

// P4Supports reports whether P4 found a hybrid the server accepts when
// offered (H1 to H4): a ServerHello naming a post-quantum group.
func P4Supports(obs []codecprobe.Observation) bool {
	for _, c := range obs {
		if c.Outcome == codecprobe.Answer && (c.Kind == codecprobe.KindServerHello || c.Kind == codecprobe.KindRetry) {
			if KexClass(hello.Group(c.Group)) != "classical" {
				return true
			}
		}
	}
	return false
}

// rank orders classes for the worst region: the level the default profile
// gives the key establishment, and below every level, a failure.
func rank(o Obs) float64 {
	if o.KEX == nil {
		return -1
	}
	p, err := score.LookupProfile(score.DefaultProfile)
	if err != nil {
		return 0
	}
	k, _, err := p.Kappa(o.KEX)
	if err != nil {
		return 0
	}
	return k
}

// Majority picks the class most regions saw, from each region's latest
// observation, and the worst of them. With no class seen twice the most
// recent observation stands. Failures count as classes: two regions that
// cannot connect outvote one that can.
func Majority(latest map[string]Obs, at map[string]time.Time) (major Obs, worst Obs, ok bool) {
	if len(latest) == 0 {
		return Obs{}, Obs{}, false
	}
	count := map[string]int{}
	for _, o := range latest {
		count[o.Class]++
	}
	regions := make([]string, 0, len(latest))
	for r := range latest {
		regions = append(regions, r)
	}
	sort.Slice(regions, func(i, j int) bool { // newest first, then by name: a fixed order
		if !at[regions[i]].Equal(at[regions[j]]) {
			return at[regions[i]].After(at[regions[j]])
		}
		return regions[i] < regions[j]
	})
	best := ""
	for _, r := range regions {
		c := latest[r].Class
		if best == "" || count[c] > count[best] {
			best = c
		}
	}
	for _, r := range regions {
		if latest[r].Class == best {
			major = latest[r]
			break
		}
	}
	worst = major
	for _, r := range regions {
		if rank(latest[r]) < rank(worst) {
			worst = latest[r]
		}
	}
	return major, worst, true
}
