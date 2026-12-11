// Package rootstore loads the Chrome Root Store from Chromium's
// root_store.textproto and root_store.certs at one commit and applies the
// acceptance checks before anything may use it.
package rootstore

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/pki/keyclass"
	"github.com/paymanprime/rating_pqc/pki/textproto"
)

// ConstraintSet mirrors chrome_root_store.ConstraintSet. An anchor is trusted
// only if at least one of its sets is satisfied.
type ConstraintSet struct {
	SCTNotAfterSec            *int64   `json:"sct_not_after_sec,omitempty"`
	SCTAllAfterSec            *int64   `json:"sct_all_after_sec,omitempty"`
	MinVersion                string   `json:"min_version,omitempty"`
	MaxVersionExclusive       string   `json:"max_version_exclusive,omitempty"`
	PermittedDNSNames         []string `json:"permitted_dns_names,omitempty"`
	SerialNotAfter            *uint64  `json:"serial_not_after,omitempty"`
	SerialAfter               *uint64  `json:"serial_after,omitempty"`
	ValidityStartsNotAfterSec *int64   `json:"validity_starts_not_after_sec,omitempty"`
	ValidityStartsAfterSec    *int64   `json:"validity_starts_after_sec,omitempty"`
}

// Anchor is one TLS trust anchor.
type Anchor struct {
	SHA256             string            `json:"sha256"`
	Subject            string            `json:"subject"`
	DisplayName        string            `json:"display_name,omitempty"`
	KeyClass           string            `json:"key_class"`
	SPKISHA256         string            `json:"spki_sha256"`
	NotAfter           time.Time         `json:"not_after"`
	Constraints        []ConstraintSet   `json:"constraints,omitempty"`
	EnforceExpiry      bool              `json:"enforce_anchor_expiry,omitempty"`
	EnforceConstraints bool              `json:"enforce_anchor_constraints,omitempty"`
	EUTL               bool              `json:"eutl,omitempty"`
	CRSRootID          int64             `json:"crs_root_id,omitempty"`
	Additional         bool              `json:"additional,omitempty"` // from additional_certs with tls_trust_anchor
	Cert               *x509.Certificate `json:"-"`
}

// Snapshot is one accepted version of the store.
type Snapshot struct {
	Commit        string   `json:"commit"`
	Version       int64    `json:"version_major"`
	Anchors       []Anchor `json:"anchors"`
	UnknownFields []string `json:"unknown_fields,omitempty"` // recorded, outside constraint sets
}

// AnchorSet returns the anchors' SHA-256 fingerprints.
func (s *Snapshot) AnchorSet() map[string]bool {
	m := map[string]bool{}
	for _, a := range s.Anchors {
		m[a.SHA256] = true
	}
	return m
}

// CountKeyClass counts anchors with a key class. With roots true it counts
// only the trust_anchors list (the roots); additional TLS anchors, such as
// intermediates Chrome trusts directly, are counted with roots false.
func (s *Snapshot) CountKeyClass(class string, roots bool) int {
	n := 0
	for _, a := range s.Anchors {
		if a.KeyClass == class && a.Additional != roots {
			n++
		}
	}
	return n
}

// MaxAnchorChange is the largest accepted change in the anchor count.
const MaxAnchorChange = 0.10

// Load parses root_store.textproto with the certificate files it refers to
// (root_store.certs and additional.certs) from one Chromium commit and checks: every anchor resolves to a certificate that parses, no
// unknown field appears in a constraint set, the version does not decrease, and
// the anchor count moves by under 10% (against prev, when given).
func Load(textprotoSrc []byte, certFiles [][]byte, commit string, prev *Snapshot) (*Snapshot, error) {
	root, err := textproto.Parse(textprotoSrc)
	if err != nil {
		return nil, fmt.Errorf("root_store.textproto: %w", err)
	}
	byHash := map[[32]byte]*x509.Certificate{}
	for i, certsPEM := range certFiles {
		for rest := certsPEM; ; {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			if b.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("certificate file %d: %w", i, err)
			}
			byHash[sha256.Sum256(b.Bytes)] = c
		}
	}
	s := &Snapshot{Commit: commit}
	seenVersion := false
	for _, f := range root.Fields {
		switch f.Name {
		case "version_major":
			if s.Version, err = f.Int(); err != nil {
				return nil, err
			}
			seenVersion = true
		case "trust_anchors", "additional_certs":
			if f.Msg == nil {
				return nil, fmt.Errorf("line %d: %s is not a message", f.Line, f.Name)
			}
			a, ok, err := anchor(f.Msg, byHash, f.Name == "additional_certs", &s.UnknownFields)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", f.Line, err)
			}
			if ok {
				s.Anchors = append(s.Anchors, a)
			}
		default:
			s.UnknownFields = append(s.UnknownFields, "RootStore."+f.Name)
		}
	}
	if !seenVersion {
		return nil, errors.New("root store: version_major missing")
	}
	if len(s.Anchors) == 0 {
		return nil, errors.New("root store: no trust anchors")
	}
	seen := map[string]bool{}
	for _, a := range s.Anchors {
		if seen[a.SHA256] {
			return nil, fmt.Errorf("root store: anchor %s listed twice", a.SHA256)
		}
		seen[a.SHA256] = true
	}
	sort.Slice(s.Anchors, func(i, j int) bool { return s.Anchors[i].SHA256 < s.Anchors[j].SHA256 })
	if prev != nil {
		if s.Version < prev.Version { // the store version never goes backwards
			return nil, fmt.Errorf("root store: version_major %d < previous %d", s.Version, prev.Version)
		}
		if d := math.Abs(float64(len(s.Anchors) - len(prev.Anchors))); d >= MaxAnchorChange*float64(len(prev.Anchors)) && d > 0 {
			return nil, fmt.Errorf("root store: anchor count moved from %d to %d", len(prev.Anchors), len(s.Anchors))
		}
	}
	return s, nil
}

func anchor(m *textproto.Message, byHash map[[32]byte]*x509.Certificate, additional bool, unknown *[]string) (Anchor, bool, error) {
	var a Anchor
	var h [32]byte
	var haveHash, tlsAnchor bool
	for _, f := range m.Fields {
		var err error
		switch f.Name {
		case "sha256_hex":
			var s string
			if s, err = f.String(); err == nil {
				b, derr := hex.DecodeString(s)
				if derr != nil || len(b) != 32 {
					return a, false, fmt.Errorf("anchor hash %q", s)
				}
				copy(h[:], b)
				haveHash = true
			}
		case "der":
			var s string
			if s, err = f.String(); err == nil {
				c, perr := x509.ParseCertificate([]byte(s))
				if perr != nil {
					return a, false, perr
				}
				h = sha256.Sum256([]byte(s))
				byHash[h] = c
				haveHash = true
			}
		case "constraints":
			if f.Msg == nil {
				return a, false, errors.New("constraints is not a message")
			}
			cs, cerr := constraintSet(f.Msg)
			if cerr != nil {
				return a, false, cerr
			}
			a.Constraints = append(a.Constraints, cs)
		case "display_name":
			a.DisplayName, err = f.String()
		case "eutl":
			a.EUTL, err = f.Bool()
		case "enforce_anchor_expiry":
			a.EnforceExpiry, err = f.Bool()
		case "enforce_anchor_constraints":
			a.EnforceConstraints, err = f.Bool()
		case "tls_trust_anchor":
			tlsAnchor, err = f.Bool()
		case "crs_root_id":
			a.CRSRootID, err = f.Int()
		case "ev_policy_oids", "trust_anchor_id":
			// not used by the TLS classifier
		default:
			*unknown = append(*unknown, "TrustAnchor."+f.Name)
		}
		if err != nil {
			return a, false, err
		}
	}
	if additional && !tlsAnchor {
		return a, false, nil // shipped with other trust information, not a TLS anchor
	}
	if !haveHash {
		return a, false, errors.New("anchor without sha256_hex or der")
	}
	c, ok := byHash[h]
	if !ok { // every anchor must resolve to a certificate
		return a, false, fmt.Errorf("anchor %x missing from the certificate files", h)
	}
	spki := keyclass.SPKISHA256(c)
	a.SHA256, a.Cert, a.Subject, a.NotAfter = hex.EncodeToString(h[:]), c, c.Subject.String(), c.NotAfter
	a.KeyClass, a.SPKISHA256, a.Additional = keyclass.OfCert(c), hex.EncodeToString(spki[:]), additional
	return a, true, nil
}

// constraintSet maps a ConstraintSet. Unknown fields fail: a constraint we do
// not understand could make an anchor narrower than we think.
func constraintSet(m *textproto.Message) (ConstraintSet, error) {
	var c ConstraintSet
	i64 := func(f textproto.Field) (*int64, error) { v, err := f.Int(); return &v, err }
	u64 := func(f textproto.Field) (*uint64, error) { v, err := f.Uint(); return &v, err }
	for _, f := range m.Fields {
		var err error
		switch f.Name {
		case "sct_not_after_sec":
			c.SCTNotAfterSec, err = i64(f)
		case "sct_all_after_sec":
			c.SCTAllAfterSec, err = i64(f)
		case "min_version":
			c.MinVersion, err = f.String()
		case "max_version_exclusive":
			c.MaxVersionExclusive, err = f.String()
		case "permitted_dns_names":
			var s string
			s, err = f.String()
			c.PermittedDNSNames = append(c.PermittedDNSNames, strings.ToLower(s))
		case "serial_not_after":
			c.SerialNotAfter, err = u64(f)
		case "serial_after":
			c.SerialAfter, err = u64(f)
		case "validity_starts_not_after_sec":
			c.ValidityStartsNotAfterSec, err = i64(f)
		case "validity_starts_after_sec":
			c.ValidityStartsAfterSec, err = i64(f)
		default:
			return c, fmt.Errorf("unknown constraint field %q at line %d: refusing the store until the loader understands it", f.Name, f.Line)
		}
		if err != nil {
			return c, err
		}
	}
	return c, nil
}
