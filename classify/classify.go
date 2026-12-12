// Package classify decides how an endpoint's certificate chain fares under a
// dated chain rule such as Chrome's distrust of ECDSA P-256 CA keys (Stage 1
// plan, Section 5). The definitions are:
//
//	N = paths valid now, T = paths valid at the cutoff,
//	o = the leaf's notAfter is on or after the cutoff,
//	Q = T if o and T is non-empty, otherwise N,
//	E: N empty; B: o and every path in Q bad; C: not o and every path in Q bad;
//	A: no path in Q bad; D: Q holds bad and clean paths.
//
// A path is bad when any CA certificate on it, the anchor included, has a key
// the rule names.
package classify

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/paymanprime/rating_pqc/pki/keyclass"
	"github.com/paymanprime/rating_pqc/pki/rootstore"
)

// Version names the classifier's definitions and code. It is stored with every
// check, and a change to the definitions or wording changes it.
const Version = "classify-1.1.0"

// Rule is a dated rule about CA keys. It is data, so more than one can exist.
type Rule struct {
	ID       string
	Cutoff   time.Time
	BadCAKey func(*x509.Certificate) bool
	// BrowserVersion is the browser version at which anchor constraint sets
	// with version bounds are evaluated.
	BrowserVersion string
}

// ChromeP256 is Chrome's rule: from 00:00 UTC on 15 March 2027, a chain to the
// Chrome Root Store fails if any CA certificate in it has an ECDSA P-256 key.
// Chrome 164 is the first version expected to apply it.
var ChromeP256 = Rule{
	ID:             "chrome-p256-ca-2027-03-15",
	Cutoff:         time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC),
	BadCAKey:       func(c *x509.Certificate) bool { return keyclass.IsP256(keyclass.OfCert(c)) },
	BrowserVersion: "164",
}

// Anchor is a trust anchor. Chrome identifies anchors by subject and key, so a
// cross-certificate carrying an anchor's subject and key ends a path there.
type Anchor struct {
	Cert *x509.Certificate
	// Constraints are the anchor's constraint sets from root_store.proto; the
	// anchor is trusted only if one of them is satisfied. None means no
	// constraints.
	Constraints []rootstore.ConstraintSet
	// EnforceExpiry and EnforceConstraints mirror the store's flags. Go's
	// verifier always checks an anchor's dates and X.509 constraints; Chrome
	// does only where these are set. A path where the two could differ goes
	// to review.
	EnforceExpiry      bool
	EnforceConstraints bool
	// OK is an extra test, for fixtures. Nil means none.
	OK func(leaf *x509.Certificate, t time.Time) bool
}

// FromStore converts the root store's anchors.
func FromStore(as []rootstore.Anchor) []Anchor {
	out := make([]Anchor, 0, len(as))
	for _, a := range as {
		if a.Cert == nil {
			continue
		}
		out = append(out, Anchor{Cert: a.Cert, Constraints: a.Constraints,
			EnforceExpiry: a.EnforceExpiry, EnforceConstraints: a.EnforceConstraints})
	}
	return out
}

// Input is everything the classifier sees for one served chain.
type Input struct {
	Leaf *x509.Certificate
	// Pool is the certificates the server sent after the leaf.
	Pool []*x509.Certificate
	// Fetched holds at most two certificates fetched from issuer URLs. They
	// are used only if no path from the served certificates is valid now.
	Fetched []*x509.Certificate
	Anchors []Anchor
	DNSName string
	Now     time.Time
	// SCTs are timestamps of SCTs delivered in the TLS handshake; the leaf's
	// embedded SCTs are read from the leaf.
	SCTs []time.Time
}

// Path runs from the leaf to an anchor certificate.
type Path []*x509.Certificate

// Class is A, B, C, D or E.
type Class byte

// Classes.
const (
	ClassA Class = 'A'
	ClassB Class = 'B'
	ClassC Class = 'C'
	ClassD Class = 'D'
	ClassE Class = 'E'
)

func (c Class) String() string {
	if c == 0 {
		return ""
	}
	return string(rune(c))
}

// Priority orders classes when one endpoint shows several chains: B before D
// before C before E before A (plan: "B before D before C before A"; E, an
// endpoint broken now at some address, ranks above A).
func (c Class) Priority() int {
	switch c {
	case ClassB:
		return 5
	case ClassD:
		return 4
	case ClassC:
		return 3
	case ClassE:
		return 2
	case ClassA:
		return 1
	}
	return 0
}

// Result is the class and the evidence behind it.
type Result struct {
	Class      Class
	Paths      []Path
	ValidNow   []Path
	ValidAtCut []Path
	Basis      string // "now" or "cutoff": which path set decided the class
	Truncated  bool   // the enumeration hit its depth or path bound
	// Review is set when the endpoint must not be classified automatically:
	// the enumeration hit a bound, or a path runs through an anchor whose
	// dates or constraints Chrome and Go judge differently.
	Review       bool
	ReviewReason string
	// UsedFetched is set when the valid paths needed a fetched certificate.
	UsedFetched bool
	// DropsBefore: valid paths exist now, but none at the cutoff, though the
	// leaf outlives it.
	DropsBefore bool
	// CleanDrops: a clean path is valid now, no clean path survives to the
	// cutoff, and the leaf outlives it (finding DROP).
	CleanDrops bool
	// Reason says why no path is valid now (class E).
	Reason EReason
	Detail string
}

// EReason is why an endpoint is class E.
type EReason string

// Reasons for class E, as worded in the report.
const (
	ReasonUntrusted    EReason = "untrusted root"
	ReasonExpired      EReason = "expired"
	ReasonNameMismatch EReason = "name mismatch"
	ReasonIncomplete   EReason = "incomplete chain"
	ReasonConstraint   EReason = "root-store constraint"
)

// Bounds on the enumeration, against hostile servers.
const (
	MaxDepth = 8   // certificates in a path, leaf included
	MaxPaths = 256 // enumeration stops here and the endpoint goes to review
)

func sameKey(a, b *x509.Certificate) bool {
	return bytes.Equal(a.RawSubject, b.RawSubject) && bytes.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo)
}

func anchorFor(c *x509.Certificate, anchors []Anchor) (Anchor, bool) {
	for _, a := range anchors {
		if sameKey(c, a.Cert) {
			return a, true
		}
	}
	return Anchor{}, false
}

// Enumerate finds every path from the leaf to an anchor, by subject and key
// identifier matching and a signature check at each step. It never trusts the
// order in which the server sent its certificates.
func Enumerate(leaf *x509.Certificate, pool []*x509.Certificate, anchors []Anchor) (paths []Path, truncated bool) {
	cands := append([]*x509.Certificate{}, pool...)
	for _, a := range anchors {
		cands = append(cands, a.Cert)
	}
	var walk func(p Path)
	walk = func(p Path) {
		if len(paths) >= MaxPaths {
			truncated = true
			return
		}
		cur := p[len(p)-1]
		if len(p) > 1 {
			if a, ok := anchorFor(cur, anchors); ok { // reached an anchor's key: the path ends here
				done := append(Path{}, p[:len(p)-1]...)
				paths = append(paths, append(done, a.Cert))
				return
			}
		}
		if len(p) >= MaxDepth {
			truncated = true
			return
		}
	next:
		for _, c := range cands {
			if !bytes.Equal(c.RawSubject, cur.RawIssuer) {
				continue
			}
			if len(cur.AuthorityKeyId) > 0 && len(c.SubjectKeyId) > 0 && !bytes.Equal(cur.AuthorityKeyId, c.SubjectKeyId) {
				continue
			}
			for _, q := range p {
				if sameKey(q, c) { // a key already on the path: a loop
					continue next
				}
			}
			if cur.CheckSignatureFrom(c) != nil {
				continue
			}
			walk(append(append(Path{}, p...), c))
		}
	}
	walk(Path{leaf})
	return dedupe(paths), truncated
}

func dedupe(ps []Path) []Path {
	var out []Path
	for _, p := range ps {
		dup := false
		for _, q := range out {
			if equal(p, q) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, p)
		}
	}
	return out
}

func equal(p, q Path) bool {
	if len(p) != len(q) {
		return false
	}
	for i := range p {
		if !bytes.Equal(p[i].Raw, q[i].Raw) {
			return false
		}
	}
	return true
}

// errConstraint marks a path refused only by the anchor's constraint sets.
var errConstraint = errors.New("anchor constraint set refuses the leaf")

// check asks Go's verifier whether this one path holds at time t, by offering
// it only the path's own certificates, then applies the anchor's constraint
// sets. It returns nil if the path is valid.
func check(p Path, in Input, r Rule, t time.Time) error {
	roots := x509.NewCertPool()
	roots.AddCert(p[len(p)-1])
	inter := x509.NewCertPool()
	for _, c := range p[1 : len(p)-1] {
		inter.AddCert(c)
	}
	chains, err := p[0].Verify(x509.VerifyOptions{
		DNSName: in.DNSName, Roots: roots, Intermediates: inter, CurrentTime: t,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return err
	}
	found := false
	for _, ch := range chains {
		if equal(Path(ch), p) {
			found = true
		}
	}
	if !found {
		return errors.New("verifier built a different chain from this path's certificates")
	}
	a, _ := anchorFor(p[len(p)-1], in.Anchors)
	if a.OK != nil && !a.OK(p[0], t) {
		return errConstraint
	}
	if len(a.Constraints) > 0 && !SatisfiesAny(a.Constraints, p[0], LeafSCTs(p[0], in.SCTs), r.BrowserVersion) {
		return errConstraint
	}
	return nil
}

// Valid reports whether the path holds at time t.
func Valid(p Path, in Input, r Rule, t time.Time) bool { return check(p, in, r, t) == nil }

// Bad reports whether any CA certificate on the path, anchor included, breaks the rule.
func Bad(p Path, r Rule) bool {
	for _, c := range p[1:] {
		if r.BadCAKey(c) {
			return true
		}
	}
	return false
}

// divergent reports whether Chrome and Go could judge a path's anchor
// differently at time t: Go checks every anchor's dates and X.509 constraints,
// Chrome only where the store says so.
func divergent(a Anchor, t time.Time) string {
	c := a.Cert
	if !a.EnforceExpiry && (t.Before(c.NotBefore) || t.After(c.NotAfter)) {
		return fmt.Sprintf("anchor %q is outside its validity at %s and the store does not enforce anchor expiry", c.Subject.CommonName, t.Format(time.DateOnly))
	}
	if !a.EnforceConstraints && hasX509Constraints(c) {
		return fmt.Sprintf("anchor %q carries X.509 constraints the store does not enforce", c.Subject.CommonName)
	}
	return ""
}

func hasX509Constraints(c *x509.Certificate) bool {
	if len(c.PermittedDNSDomains)+len(c.ExcludedDNSDomains)+len(c.PermittedIPRanges)+len(c.ExcludedIPRanges)+
		len(c.PermittedEmailAddresses)+len(c.ExcludedEmailAddresses)+len(c.PermittedURIDomains)+len(c.ExcludedURIDomains) > 0 {
		return true
	}
	if len(c.ExtKeyUsage) == 0 && len(c.UnknownExtKeyUsage) == 0 {
		return false
	}
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
			return false
		}
	}
	return true
}

// Classify applies the definitions to one served chain. Fetched certificates
// join the pool only if no path from the served ones is valid now.
func Classify(in Input, r Rule) Result {
	res := classifyPool(in, in.Pool, r)
	if len(res.ValidNow) == 0 && len(in.Fetched) > 0 {
		pool := append(append([]*x509.Certificate{}, in.Pool...), in.Fetched...)
		withF := classifyPool(in, pool, r)
		if len(withF.ValidNow) > 0 || withF.Review {
			withF.UsedFetched = len(withF.ValidNow) > 0
			return withF
		}
		// Keep the served-only result, with the reason found with the fetch.
		if len(withF.Paths) > len(res.Paths) {
			return withF
		}
	}
	return res
}

func classifyPool(in Input, pool []*x509.Certificate, r Rule) Result {
	res := Result{}
	res.Paths, res.Truncated = enumerateWith(in, pool)
	if res.Truncated {
		res.Review, res.ReviewReason = true, fmt.Sprintf("path enumeration reached its bound (%d certificates a path, %d paths)", MaxDepth, MaxPaths)
	}
	var firstErr error
	for _, p := range res.Paths {
		a, _ := anchorFor(p[len(p)-1], in.Anchors)
		errNow := check(p, in, r, in.Now)
		if errNow == nil {
			res.ValidNow = append(res.ValidNow, p)
		} else if firstErr == nil || errors.Is(errNow, errConstraint) {
			firstErr = errNow
		}
		if check(p, in, r, r.Cutoff) == nil {
			res.ValidAtCut = append(res.ValidAtCut, p)
		}
		for _, t := range []time.Time{in.Now, r.Cutoff} {
			if why := divergent(a, t); why != "" && !res.Review {
				res.Review, res.ReviewReason = true, why
			}
		}
	}
	if len(res.ValidNow) == 0 {
		res.Class = ClassE
		res.Reason, res.Detail = eReason(in, pool, res.Paths, firstErr)
		return res
	}
	decide(&res, in.Leaf, r)
	return res
}

func enumerateWith(in Input, pool []*x509.Certificate) ([]Path, bool) {
	return Enumerate(in.Leaf, pool, in.Anchors)
}

// decide sets Class, Basis, DropsBefore and CleanDrops from N, T and o.
func decide(res *Result, leaf *x509.Certificate, r Rule) {
	outlives := !leaf.NotAfter.Before(r.Cutoff)
	q, basis := res.ValidNow, "now"
	if outlives {
		if len(res.ValidAtCut) > 0 {
			q, basis = res.ValidAtCut, "cutoff"
		} else {
			res.DropsBefore = true
		}
	}
	res.Basis = basis
	bad, good := 0, 0
	for _, p := range q {
		if Bad(p, r) {
			bad++
		} else {
			good++
		}
	}
	switch {
	case good == 0 && outlives:
		res.Class = ClassB
	case good == 0:
		res.Class = ClassC
	case bad == 0:
		res.Class = ClassA
	default:
		res.Class = ClassD
	}
	if outlives {
		cleanNow, cleanAtCut := false, false
		for _, p := range res.ValidNow {
			cleanNow = cleanNow || !Bad(p, r)
		}
		for _, p := range res.ValidAtCut {
			cleanAtCut = cleanAtCut || !Bad(p, r)
		}
		res.CleanDrops = cleanNow && !cleanAtCut
	}
}

// eReason works out why no path is valid now.
func eReason(in Input, pool []*x509.Certificate, paths []Path, firstErr error) (EReason, string) {
	if len(paths) == 0 {
		if len(Dangling(in.Leaf, pool, in.Anchors)) > 0 && !selfIssuedTop(in.Leaf, pool) {
			return ReasonIncomplete, "no path to a Chrome Root Store anchor could be built from the certificates served"
		}
		return ReasonUntrusted, "the chain does not reach a Chrome Root Store anchor"
	}
	if in.Leaf.VerifyHostname(in.DNSName) != nil {
		return ReasonNameMismatch, fmt.Sprintf("the certificate does not cover %s", in.DNSName)
	}
	if errors.Is(firstErr, errConstraint) {
		return ReasonConstraint, "the anchor's Chrome Root Store constraints do not admit this certificate"
	}
	var inv x509.CertificateInvalidError
	if errors.As(firstErr, &inv) && inv.Reason == x509.Expired {
		return ReasonExpired, inv.Error()
	}
	for _, p := range paths {
		for _, c := range p[:len(p)-1] {
			if in.Now.After(c.NotAfter) || in.Now.Before(c.NotBefore) {
				return ReasonExpired, fmt.Sprintf("%q is outside its validity period", c.Subject.CommonName)
			}
		}
	}
	if firstErr != nil {
		return ReasonUntrusted, firstErr.Error()
	}
	return ReasonUntrusted, ""
}

// selfIssuedTop reports whether the served chain ends in a self-issued
// certificate that is not an anchor: a private root, not a missing issuer.
func selfIssuedTop(leaf *x509.Certificate, pool []*x509.Certificate) bool {
	cur := leaf
	for i := 0; i < MaxDepth; i++ {
		if bytes.Equal(cur.RawIssuer, cur.RawSubject) {
			return true
		}
		var next *x509.Certificate
		for _, c := range pool {
			if bytes.Equal(c.RawSubject, cur.RawIssuer) && !sameKey(c, cur) {
				next = c
				break
			}
		}
		if next == nil {
			return false
		}
		cur = next
	}
	return false
}

// Normalise maps a chain returned by Go's full verifier onto the enumerator's
// form, by ending it at the first certificate that carries an anchor's key.
func Normalise(ch []*x509.Certificate, anchors []Anchor) Path {
	for i, c := range ch {
		if i == 0 {
			continue
		}
		if a, ok := anchorFor(c, anchors); ok {
			return append(append(Path{}, ch[:i]...), a.Cert)
		}
	}
	return ch
}
