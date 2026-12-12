// Package discovery turns a check's input lines into endpoints to probe
// (Stage 1 plan, Section 7): certificate search for every domain (or the fast
// path when the hour's budget is short), DNS with the CNAME chain, ranking,
// issuer coverage and the per-domain and per-check caps.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/discovery/dnsq"
	"github.com/paymanprime/rating_pqc/pki/cdnranges"
	"github.com/paymanprime/rating_pqc/pki/ctsearch"
)

// Caps from the plan.
const (
	MaxPerDomain = 25
	MaxPerCheck  = 500
	MinPerDomain = 5
	// MaxLookups bounds DNS lookups per domain while selecting.
	MaxLookups = 150
)

// DataPathLabels are the first labels that suggest a data path (10 December
// plan, "Host ranking").
var DataPathLabels = map[string]bool{"api": true, "sftp": true, "files": true, "upload": true, "sso": true,
	"login": true, "auth": true, "portal": true, "app": true}

// FastPathLabels, with the apex, are the 14 names queried one by one when the
// whole-domain budget is short.
var FastPathLabels = []string{"www", "api", "app", "portal", "login", "sso", "auth", "secure", "my", "online", "files", "upload", "vpn"}

// FastPathNames returns the 14 names for a domain.
func FastPathNames(domain string) []string {
	out := []string{domain}
	for _, l := range FastPathLabels {
		out = append(out, l+"."+domain)
	}
	return out
}

// Sources of an endpoint, as in the endpoint table.
const (
	SourceTyped    = "typed"
	SourceCT       = "ct"
	SourceApex     = "apex"
	SourceFastPath = "fastpath"
)

// Candidate is a host under a domain with its score and, if certificate
// search found one, its newest unexpired certificate's issuer.
type Candidate struct {
	Host   string  `json:"host"`
	Source string  `json:"source"`
	Typed  bool    `json:"typed"`
	Score  float64 `json:"score"`
	// From the newest unexpired certificate logged for the host.
	HasCert     bool      `json:"has_cert"`
	NotBefore   time.Time `json:"not_before,omitempty"`
	IssuerSPKI  string    `json:"issuer_spki,omitempty"` // hex SHA-256 of the issuing CA's key
	IssuerClass string    `json:"issuer_class,omitempty"`
	// Names on that certificate, at most MaxCertNames: the evidence a V2
	// labeller reads to judge whether the host is the supplier's.
	CertNames []string `json:"cert_names,omitempty"`
}

// MaxCertNames bounds the certificate names kept per candidate.
const MaxCertNames = 12

// Score is s(h) = 1000[typed] + 500[h in {d, www.d}] + 200[first label in L]
// + 100 exp(-a/90), with a the age in days of the newest unexpired
// certificate for h (0 if there is none).
func Score(c Candidate, domain string, now time.Time) float64 {
	s := 0.0
	if c.Typed {
		s += 1000
	}
	if c.Host == domain || c.Host == "www."+domain {
		s += 500
	}
	if first, _, _ := strings.Cut(c.Host, "."); DataPathLabels[first] && c.Host != domain {
		s += 200
	}
	if c.HasCert {
		age := now.Sub(c.NotBefore).Hours() / 24
		if age < 0 {
			age = 0
		}
		s += 100 * math.Exp(-age/90)
	}
	return s
}

func under(host, domain string) bool { return host == domain || strings.HasSuffix(host, "."+domain) }

// Candidates builds and ranks the hosts under domain from certificate-search
// issuances. typed are names the user typed (the domain itself for a domain
// line). The apex and www are always candidates.
func Candidates(domain string, typed []string, iss []ctsearch.Issuance, now time.Time, source string) []Candidate {
	byHost := map[string]*Candidate{}
	get := func(h, src string) *Candidate {
		c, ok := byHost[h]
		if !ok {
			c = &Candidate{Host: h, Source: src}
			byHost[h] = c
		}
		return c
	}
	for _, is := range iss {
		if !is.NotAfter.After(now) {
			continue
		}
		for _, n := range is.DNSNames {
			h := strings.TrimSuffix(strings.ToLower(n), ".")
			if strings.HasPrefix(h, "*.") || !under(h, domain) || len(h) > 253 {
				continue
			}
			c := get(h, source)
			if !c.HasCert || is.NotBefore.After(c.NotBefore) {
				c.HasCert, c.NotBefore = true, is.NotBefore
				c.IssuerSPKI, c.IssuerClass = strings.ToLower(is.Issuer.PubkeySHA256), is.Issuer.KeyClass
				c.CertNames = c.CertNames[:0]
				for _, m := range is.DNSNames {
					if len(c.CertNames) == MaxCertNames {
						break
					}
					c.CertNames = append(c.CertNames, strings.ToLower(m))
				}
			}
		}
	}
	for _, h := range []string{domain, "www." + domain} {
		c := get(h, SourceApex)
		if c.Source != SourceTyped {
			c.Source = SourceApex
		}
	}
	for _, t := range typed {
		c := get(t, SourceTyped)
		c.Typed, c.Source = true, SourceTyped
	}
	out := make([]Candidate, 0, len(byHost))
	for _, c := range byHost {
		c.Score = Score(*c, domain, now)
		out = append(out, *c)
	}
	sortCandidates(out)
	return out
}

func sortCandidates(cs []Candidate) {
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].Score != cs[j].Score {
			return cs[i].Score > cs[j].Score
		}
		return cs[i].Host < cs[j].Host
	})
}

// Select keeps at most max hosts that resolve, in score order with ties
// broken by name, except that every distinct issuing-CA key among the
// candidates' newest certificates is represented by its best-scored host
// that resolves. resolves is called lazily, in score order.
func Select(cands []Candidate, max int, resolves func(host string) bool) []Candidate {
	ok := map[string]bool{}
	asked := map[string]bool{}
	check := func(h string) bool {
		if !asked[h] {
			asked[h] = true
			ok[h] = resolves(h)
		}
		return ok[h]
	}
	sorted := append([]Candidate(nil), cands...)
	sortCandidates(sorted)
	chosen := map[string]bool{}
	var out []Candidate
	// Issuer coverage first: issuers in the order of their best candidate.
	covered := map[string]bool{}
	for _, c := range sorted {
		if !c.HasCert || c.IssuerSPKI == "" || covered[c.IssuerSPKI] {
			continue
		}
		if len(asked) >= MaxLookups && !asked[c.Host] {
			continue
		}
		if check(c.Host) {
			covered[c.IssuerSPKI] = true
			chosen[c.Host] = true
			out = append(out, c)
		}
	}
	if len(out) > max {
		sortCandidates(out)
		out = out[:max]
		chosen = map[string]bool{}
		for _, c := range out {
			chosen[c.Host] = true
		}
	}
	for _, c := range sorted {
		if len(out) >= max {
			break
		}
		if chosen[c.Host] || (len(asked) >= MaxLookups && !asked[c.Host]) {
			continue
		}
		if check(c.Host) {
			chosen[c.Host] = true
			out = append(out, c)
		}
	}
	sortCandidates(out)
	return out
}

// Allocate shares MaxPerCheck among domains when the check has more hosts:
// each domain keeps at least MinPerDomain (or all it has), and the rest are
// shared in proportion to the hosts each discovered, largest remainder first,
// ties by domain name. counts maps a domain to its selected hosts.
func Allocate(counts map[string]int, total int) map[string]int {
	sum := 0
	for _, n := range counts {
		sum += n
	}
	out := map[string]int{}
	if sum <= total {
		for d, n := range counts {
			out[d] = n
		}
		return out
	}
	domains := make([]string, 0, len(counts))
	for d := range counts {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	left := total
	for _, d := range domains {
		out[d] = min(counts[d], MinPerDomain)
		left -= out[d]
	}
	if left <= 0 {
		return out
	}
	extra := 0
	for _, d := range domains {
		extra += counts[d] - out[d]
	}
	type rem struct {
		d string
		r float64
	}
	var rems []rem
	given := 0
	for _, d := range domains {
		want := float64(left) * float64(counts[d]-out[d]) / float64(extra)
		n := int(math.Floor(want))
		out[d] += n
		given += n
		rems = append(rems, rem{d, want - float64(n)})
	}
	sort.SliceStable(rems, func(i, j int) bool { return rems[i].r > rems[j].r })
	for i := 0; given < left && i < len(rems); i++ {
		if out[rems[i].d] < counts[rems[i].d] {
			out[rems[i].d]++
			given++
		}
	}
	return out
}

// cdnSuffixes map CNAME suffixes to a CDN label.
var cdnSuffixes = []struct{ suffix, cdn string }{
	{".cloudfront.net", "cloudfront"}, {".fastly.net", "fastly"}, {".fastlylb.net", "fastly"},
	{".akamaiedge.net", "akamai"}, {".akamai.net", "akamai"}, {".edgekey.net", "akamai"}, {".edgesuite.net", "akamai"},
	{".akamaized.net", "akamai"}, {".cdn.cloudflare.net", "cloudflare"}, {".azureedge.net", "azure"},
	{".azurefd.net", "azure"}, {".trafficmanager.net", "azure"}, {".cdn77.org", "cdn77"}, {".b-cdn.net", "bunny"},
	{".edgecastcdn.net", "edgio"}, {".llnwd.net", "edgio"}, {".incapdns.net", "imperva"},
}

// Edge labels an endpoint managed by a CDN: from published address ranges
// (inRange is then true, which raises the per-address rate limit) or from a
// CDN name in the CNAME chain.
func Edge(addrs []netip.Addr, cnames []string, set cdnranges.Set) (label string, inRange bool) {
	for _, a := range addrs {
		if l := set.Lookup(a); l != "" {
			return l, true
		}
	}
	for _, n := range cnames {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		for _, s := range cdnSuffixes {
			if strings.HasSuffix(n, s.suffix) {
				return s.cdn, false
			}
		}
	}
	return "", false
}

// CT is certificate search.
type CT interface {
	Domain(ctx context.Context, domain string) (ctsearch.Result, error)
	Host(ctx context.Context, host string) (ctsearch.Result, error)
}

// DNS resolves names.
type DNS interface {
	Lookup(ctx context.Context, name string) (dnsq.Answer, error)
}

// Guard is the deny-list guard's first checks.
type Guard interface {
	CheckName(name string) error
	CheckAddr(a netip.Addr) error
}

// Line is one accepted input line.
type Line struct {
	No     int
	Name   string
	Kind   string // "domain" or "host"
	Domain string // registrable domain
}

// Modes of discovery for a domain line.
const (
	ModeWhole    = "whole"    // whole-domain certificate search
	ModeFastPath = "fastpath" // 14 single-host queries
	ModeNoCT     = "no_ct"    // certificate search unavailable: typed hosts, apex and www
)

// Endpoint is a host kept for probing.
type Endpoint struct {
	Candidate
	Line   int          `json:"line"`
	Domain string       `json:"domain"`
	V4     []netip.Addr `json:"v4"`
	V6     []netip.Addr `json:"v6,omitempty"`
	CNAMEs []string     `json:"cnames,omitempty"`
	Edge   string       `json:"edge,omitempty"`
	InCDN  bool         `json:"in_cdn,omitempty"`
	// OptedOut: a typed host or the apex is on the deny list; it is listed
	// as not measured.
	OptedOut bool `json:"opted_out,omitempty"`
}

// Outcome is one line's discovery.
type Outcome struct {
	Endpoints   []Endpoint `json:"endpoints"`
	Mode        string     `json:"mode"`
	Truncated   bool       `json:"truncated,omitempty"` // certificate search stopped at the page cap
	CTError     string     `json:"ct_error,omitempty"`
	NotFound    []string   `json:"not_found,omitempty"` // typed names, apex or www that did not resolve
	Refused     []string   `json:"refused,omitempty"`   // names whose every address the guard refused
	Candidates  int        `json:"candidates"`
	WholePages  int        `json:"whole_pages"`  // whole-domain pages fetched (not cached)
	SinglePages int        `json:"single_pages"` // single-host pages fetched (not cached)
}

// Discoverer runs discovery for one line.
type Discoverer struct {
	CT    CT
	DNS   DNS
	CDN   cdnranges.Set
	Guard Guard
	Now   func() time.Time
}

func (d *Discoverer) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func countPages(r ctsearch.Result) int {
	if r.FromCache {
		return 0
	}
	return r.Pages
}

// Discover finds the endpoints for one line.
func (d *Discoverer) Discover(ctx context.Context, l Line, mode string) (Outcome, error) {
	now := d.now()
	out := Outcome{Mode: mode}
	var iss []ctsearch.Issuance
	var cands []Candidate
	switch {
	case l.Kind == "host":
		out.Mode = "host"
		r, err := d.CT.Host(ctx, l.Name)
		if err != nil {
			out.CTError = err.Error()
		}
		out.SinglePages += countPages(r)
		cands = Candidates(l.Domain, []string{l.Name}, r.Issuances, now, SourceTyped)
		var keep []Candidate
		for _, c := range cands {
			if c.Host == l.Name {
				keep = append(keep, c)
			}
		}
		cands = keep
	case mode == ModeWhole:
		r, err := d.CT.Domain(ctx, l.Domain)
		out.WholePages += countPages(r)
		if err != nil {
			out.CTError, out.Mode = err.Error(), ModeNoCT
		} else {
			iss, out.Truncated = r.Issuances, r.Truncated
		}
		cands = Candidates(l.Domain, []string{l.Name}, iss, now, SourceCT)
	case mode == ModeFastPath:
		seen := map[string]bool{}
		for _, n := range FastPathNames(l.Domain) {
			r, err := d.CT.Host(ctx, n)
			out.SinglePages += countPages(r)
			if err != nil {
				out.CTError = err.Error()
				continue
			}
			for _, is := range r.Issuances {
				if !seen[is.ID] {
					seen[is.ID] = true
					iss = append(iss, is)
				}
			}
		}
		cands = Candidates(l.Domain, []string{l.Name}, iss, now, SourceFastPath)
		// Only the 14 names: other SANs on the same certificates were not asked for.
		fp := map[string]bool{}
		for _, n := range FastPathNames(l.Domain) {
			fp[n] = true
		}
		var keep []Candidate
		for _, c := range cands {
			if fp[c.Host] {
				keep = append(keep, c)
			}
		}
		cands = keep
	default: // ModeNoCT
		cands = Candidates(l.Domain, []string{l.Name}, nil, now, SourceApex)
	}
	out.Candidates = len(cands)

	answers := map[string]dnsq.Answer{}
	var opted []Endpoint
	resolves := func(h string) bool {
		if err := d.Guard.CheckName(h); err != nil {
			if h == l.Name || h == l.Domain {
				opted = append(opted, Endpoint{Candidate: Candidate{Host: h, Source: SourceTyped, Typed: true}, Line: l.No, Domain: l.Domain, OptedOut: true})
			}
			return false
		}
		a, err := d.DNS.Lookup(ctx, h)
		if err != nil || a.NX || len(a.V4)+len(a.V6) == 0 {
			if h == l.Name || h == l.Domain || h == "www."+l.Domain {
				out.NotFound = append(out.NotFound, h)
			}
			return false
		}
		var v4 []netip.Addr
		refused := 0
		for _, x := range a.V4 {
			if d.Guard.CheckAddr(x) == nil {
				v4 = append(v4, x.Unmap())
			} else {
				refused++
			}
		}
		var v6 []netip.Addr
		for _, x := range a.V6 {
			if d.Guard.CheckAddr(x) == nil {
				v6 = append(v6, x)
			} else {
				refused++
			}
		}
		if len(v4)+len(v6) == 0 && refused > 0 {
			out.Refused = append(out.Refused, h)
			return false
		}
		a.V4, a.V6 = v4, v6
		answers[h] = a
		return true
	}
	for _, c := range Select(cands, MaxPerDomain, resolves) {
		a := answers[c.Host]
		e := Endpoint{Candidate: c, Line: l.No, Domain: l.Domain, V4: a.V4, V6: a.V6, CNAMEs: a.CNAMEs}
		e.Edge, e.InCDN = Edge(append(append([]netip.Addr{}, a.V4...), a.V6...), a.CNAMEs, d.CDN)
		out.Endpoints = append(out.Endpoints, e)
	}
	out.Endpoints = append(out.Endpoints, opted...)
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	return out, nil
}

// ErrNoBudget means the hour's certificate-search budget cannot cover a request.
var ErrNoBudget = errors.New("discovery: certificate-search budget exhausted for this hour")

// Note formats a line for the report's method note.
func (o Outcome) Note(l Line) []string {
	var ns []string
	switch o.Mode {
	case ModeFastPath:
		ns = append(ns, fmt.Sprintf("%s: certificate search used the fast path (14 standard names)", l.Domain))
	case ModeNoCT:
		ns = append(ns, fmt.Sprintf("%s: certificate search was unavailable; only %s and www.%s were checked", l.Domain, l.Domain, l.Domain))
	}
	if o.Truncated {
		ns = append(ns, fmt.Sprintf("%s: certificate search stopped at its page cap; some hosts may not have been seen", l.Domain))
	}
	for _, n := range o.NotFound {
		ns = append(ns, fmt.Sprintf("%s: name not found in DNS", n))
	}
	for _, n := range o.Refused {
		ns = append(ns, fmt.Sprintf("%s: every address is private or reserved; not probed", n))
	}
	return ns
}
