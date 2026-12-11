package classify

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/pki/rootstore"
)

// SatisfiesAny reports whether the leaf satisfies at least one constraint set
// (root_store.proto: an anchor with constraint sets is trusted only if one of
// them is satisfied). scts are the timestamps of the leaf's SCTs; version is
// the browser version the bounds are evaluated for.
func SatisfiesAny(sets []rootstore.ConstraintSet, leaf *x509.Certificate, scts []time.Time, version string) bool {
	if len(sets) == 0 {
		return true
	}
	for _, s := range sets {
		if Satisfies(s, leaf, scts, version) {
			return true
		}
	}
	return false
}

// Satisfies evaluates one constraint set. Every field present must hold.
// serial_not_after and serial_after apply only to Merkle Tree Certificate
// anchors and are ignored for classical anchors, as the proto says.
func Satisfies(s rootstore.ConstraintSet, leaf *x509.Certificate, scts []time.Time, version string) bool {
	if s.SCTNotAfterSec != nil {
		ok := false
		for _, t := range scts {
			if t.Unix() <= *s.SCTNotAfterSec {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if s.SCTAllAfterSec != nil {
		if len(scts) == 0 {
			return false
		}
		for _, t := range scts {
			if t.Unix() <= *s.SCTAllAfterSec {
				return false
			}
		}
	}
	if s.MinVersion != "" && CompareVersions(version, s.MinVersion) < 0 {
		return false
	}
	if s.MaxVersionExclusive != "" && CompareVersions(version, s.MaxVersionExclusive) >= 0 {
		return false
	}
	if len(s.PermittedDNSNames) > 0 {
		for _, n := range leaf.DNSNames {
			if !permitted(n, s.PermittedDNSNames) {
				return false
			}
		}
	}
	if s.ValidityStartsNotAfterSec != nil && leaf.NotBefore.Unix() > *s.ValidityStartsNotAfterSec {
		return false
	}
	if s.ValidityStartsAfterSec != nil && leaf.NotBefore.Unix() <= *s.ValidityStartsAfterSec {
		return false
	}
	return true
}

// CompareVersions compares dotted version strings component by component,
// treating missing components as zero: "164" equals "164.0" and is below
// "164.0.7000".
func CompareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		x, y := 0, 0
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// permitted reports whether a DNS name lies within one of the subtrees, as
// RFC 5280 section 4.2.1.10 interprets them: "example.com" covers the name and
// every name below it; ".example.com" covers only names below it.
func permitted(name string, subtrees []string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, t := range subtrees {
		t = strings.ToLower(strings.TrimSuffix(t, "."))
		switch {
		case t == "":
			return true
		case strings.HasPrefix(t, "."):
			if strings.HasSuffix(name, t) {
				return true
			}
		case name == t || strings.HasSuffix(name, "."+t):
			return true
		}
	}
	return false
}

// oidSCTList is the embedded SCT list extension (RFC 6962 section 3.3).
var oidSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// LeafSCTs returns the timestamps of the SCTs embedded in the leaf plus those
// delivered in the handshake. SCT signatures are not checked.
func LeafSCTs(leaf *x509.Certificate, fromTLS []time.Time) []time.Time {
	out := append([]time.Time{}, fromTLS...)
	for _, e := range leaf.Extensions {
		if !e.Id.Equal(oidSCTList) {
			continue
		}
		var list []byte
		if rest, err := asn1.Unmarshal(e.Value, &list); err != nil || len(rest) > 0 {
			continue
		}
		ts, err := ParseSCTList(list)
		if err == nil {
			out = append(out, ts...)
		}
	}
	return out
}

var errSCT = errors.New("malformed SCT")

// ParseSCTList parses a TLS-encoded SignedCertificateTimestampList and returns
// the timestamps of the version-1 SCTs in it.
func ParseSCTList(b []byte) ([]time.Time, error) {
	if len(b) < 2 || int(binary.BigEndian.Uint16(b)) != len(b)-2 {
		return nil, errSCT
	}
	b = b[2:]
	var out []time.Time
	for len(b) > 0 {
		if len(b) < 2 {
			return nil, errSCT
		}
		n := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+n {
			return nil, errSCT
		}
		if t, err := ParseSCT(b[2 : 2+n]); err == nil {
			out = append(out, t)
		}
		b = b[2+n:]
	}
	return out, nil
}

// ParseSCT returns the timestamp of one serialised SCT (version, 32-byte log
// ID, 64-bit milliseconds since the epoch, ...).
func ParseSCT(b []byte) (time.Time, error) {
	if len(b) < 1+32+8 || b[0] != 0 {
		return time.Time{}, errSCT
	}
	ms := binary.BigEndian.Uint64(b[33:41])
	if ms > 1<<53 {
		return time.Time{}, errSCT
	}
	return time.UnixMilli(int64(ms)).UTC(), nil
}

// Dangling returns the certificates reachable from the leaf through the pool,
// by issuer and subject names alone, whose issuer is neither in the pool nor
// an anchor: the places where a chain is missing a certificate.
func Dangling(leaf *x509.Certificate, pool []*x509.Certificate, anchors []Anchor) []*x509.Certificate {
	known := func(issuer []byte, self *x509.Certificate) bool {
		for _, a := range anchors {
			if string(a.Cert.RawSubject) == string(issuer) {
				return true
			}
		}
		for _, c := range pool {
			if c != self && string(c.RawSubject) == string(issuer) {
				return true
			}
		}
		return false
	}
	var out []*x509.Certificate
	seen := map[*x509.Certificate]bool{}
	queue := []*x509.Certificate{leaf}
	for len(queue) > 0 && len(seen) < 64 {
		c := queue[0]
		queue = queue[1:]
		if seen[c] {
			continue
		}
		seen[c] = true
		if string(c.RawIssuer) == string(c.RawSubject) {
			continue
		}
		if !known(c.RawIssuer, c) {
			out = append(out, c)
			continue
		}
		for _, p := range pool {
			if p != c && string(p.RawSubject) == string(c.RawIssuer) {
				queue = append(queue, p)
			}
		}
	}
	return out
}

// MaxFetches is the most issuer certificates fetched per endpoint.
const MaxFetches = 2

// FetchURLs returns the issuer URLs to fetch for a chain that has no valid
// path, nearest the leaf first, at most MaxFetches, HTTP and HTTPS only.
func FetchURLs(leaf *x509.Certificate, pool []*x509.Certificate, anchors []Anchor) []string {
	var out []string
	seen := map[string]bool{}
	for _, c := range Dangling(leaf, pool, anchors) {
		for _, u := range c.IssuingCertificateURL {
			l := strings.ToLower(u)
			if (strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")) && !seen[u] && len(u) <= 2048 {
				seen[u] = true
				out = append(out, u)
				break
			}
		}
		if len(out) == MaxFetches {
			break
		}
	}
	return out
}

// SubjectHashes returns the SHA-256 of each anchor's subject. The prober uses
// them to stop chasing issuer URLs once it reaches an anchor's name.
func SubjectHashes(anchors []Anchor) [][32]byte {
	out := make([][32]byte, 0, len(anchors))
	seen := map[[32]byte]bool{}
	for _, a := range anchors {
		h := sha256.Sum256(a.Cert.RawSubject)
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}
