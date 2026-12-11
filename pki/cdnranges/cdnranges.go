// Package cdnranges loads the address ranges CDN providers publish, so Stage 1
// can label an endpoint as CDN-managed (an "edge"): its TLS is the provider's,
// not the supplier's.
package cdnranges

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"

	"github.com/paymanprime/rating_pqc/probe/guard"
)

// Published lists.
var URLs = map[string][]string{
	"cloudflare": {"https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"},
	"cloudfront": {"https://ip-ranges.amazonaws.com/ip-ranges.json"},
	"fastly":     {"https://api.fastly.com/public-ip-list"},
	"google":     {"https://www.gstatic.com/ipranges/goog.json"},
}

// Set maps provider to its prefixes.
type Set map[string][]netip.Prefix

func parsePrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return p, err
	}
	if p.Masked() != p {
		return p, fmt.Errorf("prefix %s has host bits set", p)
	}
	return p, nil
}

// ParseLines reads one prefix per line (Cloudflare's format).
func ParseLines(b []byte) ([]netip.Prefix, error) {
	var out []netip.Prefix
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		p, err := parsePrefix(l)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, sc.Err()
}

// ParseAWS reads ip-ranges.json and returns the CLOUDFRONT prefixes.
func ParseAWS(b []byte) ([]netip.Prefix, error) {
	var j struct {
		Prefixes []struct {
			IPPrefix string `json:"ip_prefix"`
			Service  string `json:"service"`
		} `json:"prefixes"`
		IPv6Prefixes []struct {
			IPv6Prefix string `json:"ipv6_prefix"`
			Service    string `json:"service"`
		} `json:"ipv6_prefixes"`
	}
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, p := range j.Prefixes {
		if p.Service == "CLOUDFRONT" {
			x, err := parsePrefix(p.IPPrefix)
			if err != nil {
				return nil, err
			}
			out = append(out, x)
		}
	}
	for _, p := range j.IPv6Prefixes {
		if p.Service == "CLOUDFRONT" {
			x, err := parsePrefix(p.IPv6Prefix)
			if err != nil {
				return nil, err
			}
			out = append(out, x)
		}
	}
	return out, nil
}

// ParseFastly reads Fastly's public-ip-list.
func ParseFastly(b []byte) ([]netip.Prefix, error) {
	var j struct {
		Addresses     []string `json:"addresses"`
		IPv6Addresses []string `json:"ipv6_addresses"`
	}
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, s := range append(j.Addresses, j.IPv6Addresses...) {
		p, err := parsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// ParseGoogle reads goog.json.
func ParseGoogle(b []byte) ([]netip.Prefix, error) {
	var j struct {
		Prefixes []struct {
			IPv4 string `json:"ipv4Prefix"`
			IPv6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, p := range j.Prefixes {
		s := p.IPv4 + p.IPv6
		x, err := parsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, nil
}

// MaxChange is the largest accepted change in a provider's prefix count.
const MaxChange = 0.20

// Validate checks the set against the previous accepted set: every provider
// present and non-empty, no prefix in private or reserved space, and no
// provider's count moving by 20% or more.
func Validate(s, prev Set) error {
	var errs []error
	for name := range URLs {
		if len(s[name]) == 0 {
			errs = append(errs, fmt.Errorf("%s: no prefixes", name))
		}
	}
	for name, ps := range s {
		for _, p := range ps {
			if guard.SpecialPurpose(p) {
				errs = append(errs, fmt.Errorf("%s: %s is private or reserved space", name, p))
			}
		}
		if old := len(prev[name]); old > 0 {
			if d := math.Abs(float64(len(ps)-old)) / float64(old); d >= MaxChange {
				errs = append(errs, fmt.Errorf("%s: prefix count moved from %d to %d", name, old, len(ps)))
			}
		}
	}
	return errors.Join(errs...)
}

// Lookup returns the provider whose prefixes contain a, or "".
func (s Set) Lookup(a netip.Addr) string {
	names := make([]string, 0, len(s))
	for n := range s {
		names = append(names, n)
	}
	sort.Strings(names)
	a = a.Unmap()
	for _, n := range names {
		for _, p := range s[n] {
			if p.Contains(a) {
				return n
			}
		}
	}
	return ""
}
