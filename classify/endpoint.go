package classify

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/pki/keyclass"
	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/policy"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
)

// Observation is one probe handshake, as the classifier needs it.
type Observation struct {
	Probe   string // "P1a", "P1b" or "P1c"
	Region  string
	Addr    netip.Addr
	Outcome string // "ok" or the failure outcome
	Version uint16
	CurveID uint16
	HRR     bool
	Chain   []*x509.Certificate // as served, leaf first
	SCTs    []time.Time         // from the handshake
}

// OK reports whether the handshake completed.
func (o Observation) OK() bool { return o.Outcome == "ok" && len(o.Chain) > 0 }

// EndpointInput is everything known about one endpoint after probing.
type EndpointInput struct {
	Host    string
	Now     time.Time
	Anchors []Anchor
	Obs     []Observation
	// Fetched are issuer certificates fetched for this endpoint, at most two.
	Fetched []*x509.Certificate
	// Edge is the CDN that manages the endpoint, from address ranges or the
	// CNAME chain, or "".
	Edge string
	// CTIssuerSPKI is the SHA-256 of the issuing-CA key of the newest
	// certificate logged for the host, from certificate search, or nil.
	CTIssuerSPKI  []byte
	CTIssuerClass string
	// Codec holds the R0.1 hellos (P4, P6), when the check's probe set ran them.
	Codec []CodecObs
}

// Status of an endpoint.
const (
	StatusMeasured    = "measured"
	StatusNotMeasured = "not_measured"
	StatusReview      = "review"
)

// ChainResult is the classification of one distinct served chain.
type ChainResult struct {
	Key    string       // SHA-256 of the served certificates, concatenated
	Addrs  []netip.Addr // where it was served
	Served []*x509.Certificate
	Result Result
}

// EndpointResult is an endpoint's class, its evidence and its findings.
type EndpointResult struct {
	Status            string
	NotMeasuredReason string
	Class             Class
	Decisive          *ChainResult
	Chains            []ChainResult
	Findings          []Finding
	// FetchURLs lists issuer URLs worth fetching: set when no chain has a
	// valid path and nothing has been fetched yet.
	FetchURLs []string
	// Stage2 is what the R0.1 probes showed.
	Stage2 Stage2Result
}

// Finding is one row of the report's findings column.
type Finding struct {
	Code   string         `json:"code"`
	Detail map[string]any `json:"detail,omitempty"`
}

// chainKey identifies a served chain by its certificates.
func chainKey(chain []*x509.Certificate) string {
	h := sha256.New()
	for _, c := range chain {
		s := sha256.Sum256(c.Raw)
		h.Write(s[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ClassifyEndpoint classifies every distinct chain the endpoint served, takes
// the highest-priority class among them, and computes the findings.
func ClassifyEndpoint(in EndpointInput, r Rule) EndpointResult {
	var out EndpointResult
	byKey := map[string]int{}
	for _, o := range in.Obs {
		if !o.OK() {
			continue
		}
		k := chainKey(o.Chain)
		i, ok := byKey[k]
		if !ok {
			i = len(out.Chains)
			byKey[k] = i
			out.Chains = append(out.Chains, ChainResult{Key: k, Served: o.Chain})
		}
		if !containsAddr(out.Chains[i].Addrs, o.Addr) {
			out.Chains[i].Addrs = append(out.Chains[i].Addrs, o.Addr)
		}
	}
	if len(out.Chains) == 0 {
		out.Status = StatusNotMeasured
		out.NotMeasuredReason = notMeasuredReason(in.Obs)
		out.Stage2 = Stage2(in) // kept with the observations; a not-measured endpoint has no findings
		return out
	}
	scts := map[string][]time.Time{}
	for _, o := range in.Obs {
		if o.OK() {
			k := chainKey(o.Chain)
			scts[k] = append(scts[k], o.SCTs...)
		}
	}
	best := -1
	review := ""
	for i := range out.Chains {
		c := &out.Chains[i]
		c.Result = Classify(Input{Leaf: c.Served[0], Pool: c.Served[1:], Fetched: in.Fetched,
			Anchors: in.Anchors, DNSName: in.Host, Now: in.Now, SCTs: scts[c.Key]}, r)
		if c.Result.Review && review == "" {
			review = c.Result.ReviewReason
		}
		if best < 0 || c.Result.Class.Priority() > out.Chains[best].Result.Class.Priority() {
			best = i
		}
	}
	out.Decisive = &out.Chains[best]
	out.Class = out.Decisive.Result.Class
	out.Status = StatusMeasured
	if review != "" {
		out.Status = StatusReview
	}
	if len(in.Fetched) == 0 {
		anyValid := false
		for _, c := range out.Chains {
			anyValid = anyValid || len(c.Result.ValidNow) > 0
		}
		if !anyValid {
			for _, c := range out.Chains {
				for _, u := range FetchURLs(c.Served[0], c.Served[1:], in.Anchors) {
					if len(out.FetchURLs) < MaxFetches && !containsString(out.FetchURLs, u) {
						out.FetchURLs = append(out.FetchURLs, u)
					}
				}
			}
		}
	}
	out.Stage2 = Stage2(in)
	out.Findings = findings(in, &out)
	return out
}

func containsAddr(as []netip.Addr, a netip.Addr) bool {
	for _, b := range as {
		if a == b {
			return true
		}
	}
	return false
}

func containsString(ss []string, s string) bool {
	for _, t := range ss {
		if s == t {
			return true
		}
	}
	return false
}

// notMeasuredReason says why no probe completed a handshake. A deny-listed or
// guard-refused endpoint says so; otherwise the browser-like probe's outcome
// is the reason, falling back to any probe's.
func notMeasuredReason(obs []Observation) string {
	if len(obs) == 0 {
		return "no probe result"
	}
	all := func(outcome string) bool {
		for _, o := range obs {
			if o.Outcome != outcome {
				return false
			}
		}
		return true
	}
	switch {
	case all("denylisted"):
		return "opted out"
	case all("guard_refused"):
		return "address refused"
	}
	for _, p := range []string{"P1a", "P1c", "P1b"} {
		for _, o := range obs {
			if o.Probe == p && o.Outcome != "" && o.Outcome != "ok" {
				return o.Outcome
			}
		}
	}
	return obs[0].Outcome
}

// Finding codes, in the order of the plan's findings table.
const (
	FindHYB  = "HYB"
	FindCNSA = "CNSA"
	FindCLS  = "CLS"
	FindPQF  = "PQF"
	FindHRR  = "HRR"
	FindT12  = "T12"
	FindLEAF = "LEAF"
	FindINC  = "INC"
	FindXTRA = "XTRA"
	FindADDR = "ADDR"
	FindDROP = "DROP"
	FindCTD  = "CTD"
	FindEDGE = "EDGE"
)

// FindingOrder is the report's order.
var FindingOrder = []string{FindHYB, FindCNSA, FindCLS, FindPOL, FindPQF, FindSPLIT, FindPQLOST, FindHRR, FindDRAFT, FindT12, FindLEAF, FindINC, FindXTRA, FindADDR, FindDROP, FindCTD, FindEDGE}

func isHybrid(id uint16) bool {
	return id == uint16(tlsconfig.X25519MLKEM768) || id == uint16(tlsconfig.SecP256r1MLKEM768)
}

func findings(in EndpointInput, out *EndpointResult) []Finding {
	var fs []Finding
	add := func(code string, detail map[string]any) { fs = append(fs, Finding{code, detail}) }

	var p1aOK, p1bOK, anyOK, tls13 bool
	var p1aHybrid uint16
	var p1aClassical uint16
	p1aFailRegions := map[string]bool{}
	p1aAlert := ""
	p1cOK, hrr := false, false
	var cnsa bool
	for _, o := range in.Obs {
		ok := o.OK()
		anyOK = anyOK || ok
		if ok && o.Version == tls.VersionTLS13 {
			tls13 = true
		}
		switch o.Probe {
		case "P1a":
			if ok {
				p1aOK = true
				if isHybrid(o.CurveID) {
					p1aHybrid = o.CurveID
				} else {
					p1aClassical = o.CurveID
				}
				hrr = hrr || o.HRR
			} else if o.Outcome != "denylisted" && o.Outcome != "guard_refused" && o.Outcome != "" {
				p1aFailRegions[o.Region] = true
				if strings.HasPrefix(o.Outcome, "tls_alert:") {
					p1aAlert = o.Outcome
				}
			}
		case "P1b":
			if ok {
				p1bOK = true
				cnsa = cnsa || o.CurveID == uint16(tlsconfig.SecP384r1MLKEM1024)
			}
		case "P1c":
			p1cOK = p1cOK || ok
		}
	}
	if p1aHybrid != 0 {
		add(FindHYB, map[string]any{"group": tlsconfig.GroupName(p1aHybrid)})
	}
	if cnsa {
		add(FindCNSA, map[string]any{"group": tlsconfig.GroupName(uint16(tlsconfig.SecP384r1MLKEM1024))})
	}
	s2 := out.Stage2
	if p1aOK && p1aHybrid == 0 && !p1bOK {
		d := map[string]any{"group": tlsconfig.GroupName(p1aClassical)}
		switch s2.Policy { // whether the fix is a group order or an upgrade
		case policy.ClassicalFirst:
			d["hybrid_supported"] = true
		case policy.NoHybrid:
			d["hybrid_supported"] = false
		}
		add(FindCLS, d)
	}
	if s2.Ran && s2.Policy != policy.Inconclusive {
		add(FindPOL, map[string]any{"class": string(s2.Policy)})
	}
	if !p1aOK && p1cOK && (len(p1aFailRegions) >= 2 || p1aAlert != "") {
		regions := make([]string, 0, len(p1aFailRegions))
		for r := range p1aFailRegions {
			regions = append(regions, r)
		}
		sort.Strings(regions)
		d := map[string]any{"regions": regions}
		if p1aAlert != "" {
			d["alert"] = p1aAlert
		}
		if s2.Ran { // R0.1 names the cause
			switch s2.Drop {
			case codecprobe.DropSplit:
				d["cause"] = FindSPLIT
			case codecprobe.DropPQLost:
				d["cause"] = FindPQLOST
			default:
				d["cause"] = "undetermined"
			}
		}
		add(FindPQF, d)
	}
	switch s2.Drop {
	case codecprobe.DropSplit:
		add(FindSPLIT, nil)
	case codecprobe.DropPQLost:
		add(FindPQLOST, nil)
	}
	if hrr {
		var d map[string]any
		if s2.Policy == policy.RetriesForPQ {
			d = map[string]any{"policy": string(s2.Policy)}
		}
		add(FindHRR, d)
	}
	if s2.Draft {
		add(FindDRAFT, nil)
	}
	if anyOK && !tls13 {
		add(FindT12, nil)
	}

	leafP256 := false
	for _, c := range out.Chains {
		leafP256 = leafP256 || keyclass.IsP256(keyclass.OfCert(c.Served[0]))
	}
	if leafP256 {
		add(FindLEAF, nil)
	}
	for _, c := range out.Chains {
		if c.Result.UsedFetched {
			add(FindINC, nil)
			break
		}
	}
	var extra []string
	for _, c := range out.Chains {
		extra = append(extra, unusedServed(c)...)
	}
	if len(extra) > 0 {
		add(FindXTRA, map[string]any{"subjects": extra})
	}
	if addrs := differingAddrs(out.Chains); len(addrs) > 1 {
		add(FindADDR, map[string]any{"addresses": addrs})
	}
	if out.Decisive != nil && out.Decisive.Result.CleanDrops {
		add(FindDROP, nil)
	}
	if obs := issuerSPKI(out.Decisive); len(in.CTIssuerSPKI) > 0 && obs != nil && !bytes.Equal(obs, in.CTIssuerSPKI) {
		add(FindCTD, map[string]any{"predicted_issuer_key": in.CTIssuerClass, "observed_issuer_key": issuerClass(out.Decisive)})
	}
	if in.Edge != "" {
		add(FindEDGE, map[string]any{"cdn": in.Edge})
	}
	return fs
}

// unusedServed lists served certificates (other than the leaf) that lie on
// no path valid now, compared by subject and key, for a chain that has one.
func unusedServed(c ChainResult) []string {
	if len(c.Result.ValidNow) == 0 {
		return nil
	}
	var out []string
	for _, s := range c.Served[1:] {
		used := false
		for _, p := range c.Result.ValidNow {
			for _, q := range p {
				if sameKey(s, q) {
					used = true
				}
			}
		}
		if !used {
			out = append(out, s.Subject.String())
		}
	}
	return out
}

// differingAddrs returns the addresses involved when different addresses
// served different chains.
func differingAddrs(chains []ChainResult) []string {
	if len(chains) < 2 {
		return nil
	}
	perAddr := map[netip.Addr]map[string]bool{}
	for _, c := range chains {
		for _, a := range c.Addrs {
			if perAddr[a] == nil {
				perAddr[a] = map[string]bool{}
			}
			perAddr[a][c.Key] = true
		}
	}
	if len(perAddr) < 2 {
		return nil
	}
	sig := func(m map[string]bool) string {
		ks := make([]string, 0, len(m))
		for k := range m {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		return strings.Join(ks, ",")
	}
	var first string
	differ := false
	var addrs []string
	for a, m := range perAddr {
		s := sig(m)
		if first == "" {
			first = s
		} else if s != first {
			differ = true
		}
		addrs = append(addrs, a.String())
	}
	if !differ {
		return nil
	}
	sort.Strings(addrs)
	return addrs
}

// issuer returns the leaf's issuing CA certificate for a chain: the second
// certificate of its first valid path, or a served certificate whose subject
// matches the leaf's issuer.
func issuer(c *ChainResult) *x509.Certificate {
	if c == nil {
		return nil
	}
	if len(c.Result.ValidNow) > 0 && len(c.Result.ValidNow[0]) > 1 {
		return c.Result.ValidNow[0][1]
	}
	for _, s := range c.Served[1:] {
		if bytes.Equal(s.RawSubject, c.Served[0].RawIssuer) {
			return s
		}
	}
	return nil
}

func issuerSPKI(c *ChainResult) []byte {
	if i := issuer(c); i != nil {
		h := keyclass.SPKISHA256(i)
		return h[:]
	}
	return nil
}

func issuerClass(c *ChainResult) string {
	if i := issuer(c); i != nil {
		return keyclass.OfCert(i)
	}
	return ""
}
