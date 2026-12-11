// Package guard decides which addresses a probe may connect to. It is applied
// twice: to every resolved address, and again inside the dialer to the address
// actually being connected, which defeats DNS rebinding.
package guard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// blocked lists special-purpose ranges (IANA special-purpose registries, RFC 6890 and successors).
var blocked = mustPrefixes(
	// IPv4
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24",
	"192.168.0.0/16", "192.175.48.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"224.0.0.0/4", "240.0.0.0/4",
	// IPv6 inside 2000::/3 that must still be refused
	"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
)

// global6 is the only IPv6 space a probe may reach.
var global6 = netip.MustParsePrefix("2000::/3")

func mustPrefixes(ss ...string) []netip.Prefix {
	ps := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		ps[i] = netip.MustParsePrefix(s)
	}
	return ps
}

// ErrRefused wraps every refusal so callers can count them.
var ErrRefused = errors.New("address refused by guard")

// Check returns nil if a probe may connect to a. Extra prefixes (our own VPC
// ranges, opted-out prefixes from the deny list) are refused as well.
func Check(a netip.Addr, extra ...netip.Prefix) error {
	if !a.IsValid() {
		return fmt.Errorf("%w: invalid", ErrRefused)
	}
	a = a.Unmap() // ::ffff:127.0.0.1 is 127.0.0.1
	if a.Zone() != "" {
		return fmt.Errorf("%w: zoned address %s", ErrRefused, a)
	}
	if a.Is6() && !global6.Contains(a) {
		return fmt.Errorf("%w: %s is outside 2000::/3", ErrRefused, a)
	}
	for _, p := range blocked {
		if p.Contains(a) {
			return fmt.Errorf("%w: %s is in %s", ErrRefused, a, p)
		}
	}
	for _, p := range extra {
		if p.Contains(a) {
			return fmt.Errorf("%w: %s is in %s", ErrRefused, a, p)
		}
	}
	return nil
}

// Control is a net.Dialer Control function: it sees the address the kernel is
// about to connect to, after resolution, and refuses it if Check does.
func Control(extra ...netip.Prefix) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrRefused, err)
		}
		a, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrRefused, err)
		}
		return Check(a, extra...)
	}
}

// SpecialPurpose reports whether a prefix overlaps any special-purpose range
// or lies outside global IPv6 space. Reference-data jobs use it to reject a
// provider list that claims private or reserved space.
func SpecialPurpose(p netip.Prefix) bool {
	p = p.Masked()
	if p.Addr().Is6() && !p.Addr().Is4In6() && !global6.Overlaps(p) {
		return true
	}
	if p.Addr().Is6() && p.Bits() < global6.Bits() {
		return true // wider than 2000::/3: covers non-global space
	}
	for _, b := range blocked {
		if b.Overlaps(p) {
			return true
		}
	}
	return false
}
