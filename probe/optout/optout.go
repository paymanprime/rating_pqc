// Package optout defines an opt-out request and the rules for its scope. It is
// shared by the responder, which takes requests from the public form, and the
// deny-list publisher, which turns them into signed deny-list entries.
package optout

import (
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"github.com/paymanprime/rating_pqc/pki/psl"
)

// Scope types.
const (
	Host   = "host"   // one exact name
	Domain = "domain" // the name and everything below it
	Prefix = "prefix" // an IPv4 or IPv6 prefix
)

var (
	// ErrInvalid marks a request that cannot be applied as written.
	ErrInvalid = errors.New("invalid opt-out request")
	// ErrTooBroad marks a valid request that would stop scanning of a whole
	// public suffix or a very large address block. It is held for a person to
	// review instead of being applied at once (Stage 0 plan: M removes or
	// declines entries that are plainly abusive).
	ErrTooBroad = errors.New("opt-out scope too broad to apply without review")
)

// Smallest prefixes applied without review.
const (
	MinIPv4Bits = 16
	MinIPv6Bits = 32
)

// Request is one opt-out as it travels on the intake queue.
type Request struct {
	Ref        string    `json:"ref"`
	ScopeType  string    `json:"scope_type"`
	Scope      string    `json:"scope"`
	Email      string    `json:"email"`
	Note       string    `json:"note,omitempty"`
	ReceivedAt time.Time `json:"received_at"`
	Via        string    `json:"via,omitempty"` // the responder host name that took it
}

// NewRef returns a reference number for the requester, such as OPT-K3M2Q9ZT7W.
func NewRef() string {
	b := make([]byte, 7)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "OPT-" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)[:10]
}

// NormalizeScope validates a scope and returns its canonical form. A scope that
// is valid but too broad returns the canonical form and ErrTooBroad.
func NormalizeScope(typ, scope string) (string, error) {
	scope = strings.TrimSpace(scope)
	switch typ {
	case Host, Domain:
		name, err := NormalizeName(scope)
		if err != nil {
			return "", err
		}
		if typ == Domain && psl.IsPublicSuffix(name) {
			return name, fmt.Errorf("%w: %s is a public suffix", ErrTooBroad, name)
		}
		return name, nil
	case Prefix:
		p, err := ParsePrefix(scope)
		if err != nil {
			return "", err
		}
		if (p.Addr().Is4() && p.Bits() < MinIPv4Bits) || (p.Addr().Is6() && p.Bits() < MinIPv6Bits) {
			return p.String(), fmt.Errorf("%w: %s", ErrTooBroad, p)
		}
		return p.String(), nil
	}
	return "", fmt.Errorf("%w: unknown scope type %q", ErrInvalid, typ)
}

// ParsePrefix accepts a prefix or a single address and returns it masked.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("%w: zoned address", ErrInvalid)
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 { // ::ffff:10.0.0.0/104 is 10.0.0.0/8
			return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%w: %q is not an address or prefix", ErrInvalid, s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// NormalizeName lower-cases a DNS name, drops a trailing dot and checks its
// syntax. Names must be in ASCII form; internationalised names are entered in
// their xn-- form.
func NormalizeName(s string) (string, error) {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if n == "" || len(n) > 253 {
		return "", fmt.Errorf("%w: name length", ErrInvalid)
	}
	if _, err := netip.ParseAddr(n); err == nil {
		return "", fmt.Errorf("%w: %q is an address; use the prefix type", ErrInvalid, s)
	}
	labels := strings.Split(n, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%w: %q needs at least two labels", ErrInvalid, s)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", fmt.Errorf("%w: bad label in %q", ErrInvalid, s)
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return "", fmt.Errorf("%w: %q has a character outside letters, digits and hyphen (enter internationalised names in xn-- form)", ErrInvalid, s)
			}
		}
	}
	if allDigits(labels[len(labels)-1]) {
		return "", fmt.Errorf("%w: numeric top-level label in %q", ErrInvalid, s)
	}
	return n, nil
}

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Validate checks every field and canonicalises the scope in place. It returns
// ErrTooBroad (wrapped) for a request that must wait for review.
func (r *Request) Validate() error {
	if !strings.HasPrefix(r.Ref, "OPT-") || len(r.Ref) != 14 {
		return fmt.Errorf("%w: reference", ErrInvalid)
	}
	addr, err := mail.ParseAddress(strings.TrimSpace(r.Email))
	if err != nil || len(addr.Address) > 254 || !strings.Contains(addr.Address[strings.LastIndex(addr.Address, "@")+1:], ".") {
		return fmt.Errorf("%w: email address", ErrInvalid)
	}
	r.Email = strings.ToLower(addr.Address)
	r.Note = cleanNote(r.Note)
	scope, err := NormalizeScope(r.ScopeType, r.Scope)
	if scope != "" {
		r.Scope = scope
	}
	return err
}

// MaxNote is the longest note kept, in characters.
const MaxNote = 1000

func cleanNote(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > MaxNote {
		s = string(r[:MaxNote])
	}
	return s
}
