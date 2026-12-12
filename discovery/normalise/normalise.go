// Package normalise turns one line of user input into a host name to probe or a
// registrable domain to discover, or a reason for refusing it (Stage 1 plan,
// Section 7.1). The steps run in this order:
//
//  1. trim it and lower-case it;
//  2. skip blank lines and lines starting with #;
//  3. strip any scheme, path, query, fragment and user information;
//  4. split off a port;
//  5. refuse bracketed or bare IP addresses;
//  6. map internationalised names to ASCII with IDNA;
//  7. refuse wildcards, names over 253 characters, names with fewer than two
//     labels, and labels that are not valid host-name labels;
//  8. refuse a numeric last label (2130706433, 127.1, 0x7f000001) and a
//     reserved top-level domain (localhost, internal, onion, ...);
//  9. find the registrable domain with the public-suffix list, and refuse a
//     name that is itself a public suffix.
package normalise

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/paymanprime/rating_pqc/discovery/idna"
	"github.com/paymanprime/rating_pqc/pki/psl"
)

// Kind is what a line became.
type Kind string

// Kinds.
const (
	Domain   Kind = "domain"   // discover hosts under it
	Host     Kind = "host"     // probe exactly this name
	Rejected Kind = "rejected" // Reason says why
	Skip     Kind = "skip"     // blank line or comment
)

// Line is one normalised input line.
type Line struct {
	No     int    `json:"line_no"`
	Raw    string `json:"raw"`
	Name   string `json:"name,omitempty"`
	Kind   Kind   `json:"kind"`
	Port   int    `json:"port,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Registrable returns the registrable domain of a name (public suffix plus one
// label), or an error if the name is itself a public suffix.
type Registrable func(name string) (string, error)

// PSL is the production Registrable, from the compiled-in Public Suffix List.
var PSL Registrable = psl.EffectiveTLDPlusOne

var (
	scheme = regexp.MustCompile(`^[a-z][a-z0-9+.\-]*://`)
	label  = regexp.MustCompile(`^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?$`)
	digits = regexp.MustCompile(`^[0-9]+$`)
	hexnum = regexp.MustCompile(`^0x[0-9a-f]+$`)
)

// reservedTLDs are special-use or never-delegated top-level names (RFC 6761,
// 6762, 7686, 8375, 9476, ICANN's .internal, and the names ICANN will not
// delegate because of collisions). Names under them could reach private
// systems through the resolver, so they are refused before resolution.
var reservedTLDs = map[string]bool{
	"localhost": true, "local": true, "internal": true, "invalid": true, "test": true,
	"example": true, "onion": true, "alt": true, "arpa": true, "home": true, "corp": true,
	"mail": true, "lan": true, "intranet": true, "private": true,
}

// MaxLineLength bounds one input line, before any parsing.
const MaxLineLength = 2048

func reject(raw, why string) Line { return Line{Raw: raw, Kind: Rejected, Reason: why} }

// Normalise applies the steps above to one line.
func Normalise(raw string, reg Registrable) Line {
	if len(raw) > MaxLineLength {
		return reject(strings.ToValidUTF8(raw[:64], "")+"…", fmt.Sprintf("line is longer than %d characters", MaxLineLength))
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || strings.HasPrefix(s, "#") {
		return Line{Raw: raw, Kind: Skip}
	}
	s = scheme.ReplaceAllString(s, "")
	if i := strings.IndexAny(s, "/?#\\"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	port := 443
	if strings.HasPrefix(s, "[") {
		return reject(raw, "IP addresses are not accepted")
	}
	if strings.Count(s, ":") == 1 {
		h, p, _ := strings.Cut(s, ":")
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return reject(raw, "port is not a number from 1 to 65535")
		}
		s, port = h, n
	} else if strings.Count(s, ":") > 1 {
		return reject(raw, "IP addresses are not accepted")
	}
	s = strings.TrimSuffix(s, ".")
	if _, err := netip.ParseAddr(s); err == nil {
		return reject(raw, "IP addresses are not accepted")
	}
	if strings.Contains(s, "*") {
		return reject(raw, "wildcards are not accepted; enter the domain instead")
	}
	a, err := idna.ToASCII(s)
	if err != nil {
		return reject(raw, "internationalised name refused: "+err.Error())
	}
	s = strings.TrimSuffix(a, ".")
	if _, err := netip.ParseAddr(s); err == nil {
		return reject(raw, "IP addresses are not accepted")
	}
	if len(s) == 0 || len(s) > 253 {
		return reject(raw, "name is empty or longer than 253 characters")
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return reject(raw, "a name needs at least two labels")
	}
	for _, l := range labels {
		if !label.MatchString(l) {
			return reject(raw, fmt.Sprintf("label %q is not a valid host-name label", l))
		}
	}
	last := labels[len(labels)-1]
	if digits.MatchString(last) || hexnum.MatchString(last) {
		return reject(raw, "numeric top-level label: looks like an IP address")
	}
	if reservedTLDs[last] {
		return reject(raw, fmt.Sprintf(".%s is a reserved top-level domain, not a public one", last))
	}
	r, err := reg(s)
	if err != nil {
		return reject(raw, "name is a public suffix, not a domain")
	}
	l := Line{Raw: raw, Name: s, Port: port, Kind: Host}
	if r == s {
		l.Kind = Domain
	}
	if port != 443 {
		l.Reason = fmt.Sprintf("port %d is not measured in this release; port 443 is used", port)
		l.Port = 443
	}
	return l
}

// MaxLines is the most names one check accepts.
const MaxLines = 50

// All normalises every line of a submission. Lines are numbered from 1;
// skipped lines are dropped. Names beyond MaxLines, and repeats of an
// earlier name, are refused with a reason.
func All(input string, reg Registrable) []Line {
	var out []Line
	accepted := 0
	seen := map[string]int{}
	for i, raw := range strings.Split(strings.ReplaceAll(input, "\r\n", "\n"), "\n") {
		l := Normalise(raw, reg)
		l.No = i + 1
		switch l.Kind {
		case Skip:
			continue
		case Domain, Host:
			if first, dup := seen[l.Name]; dup {
				l = Line{No: l.No, Raw: l.Raw, Kind: Rejected, Reason: fmt.Sprintf("repeats line %d", first)}
			} else if accepted == MaxLines {
				l = Line{No: l.No, Raw: l.Raw, Kind: Rejected, Reason: fmt.Sprintf("a check takes at most %d names", MaxLines)}
			} else {
				seen[l.Name] = l.No
				accepted++
			}
		}
		out = append(out, l)
	}
	return out
}

// Accepted returns the domain and host lines.
func Accepted(ls []Line) []Line {
	var out []Line
	for _, l := range ls {
		if l.Kind == Domain || l.Kind == Host {
			out = append(out, l)
		}
	}
	return out
}
