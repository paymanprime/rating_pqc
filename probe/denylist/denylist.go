// Package denylist is the signed list of scopes our probes must not contact.
//
// The list is a JSON document in canonical form (sorted keys, no whitespace)
// with a serial number, an issue time and the entries. A KMS key of type
// ECC_NIST_P384 signs it with ECDSA over SHA-384. Probe hosts fetch it every five
// minutes and accept it only if the signature verifies, the serial has not gone
// backwards and the issue time is less than 24 hours old. A host whose last good
// list is older than 24 hours probes nothing: it fails closed.
package denylist

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/probe/optout"
)

// MaxAge is how old a list may be before probing stops.
const MaxAge = 24 * time.Hour

// MaxClockSkew bounds how far in the future an issue time may be.
const MaxClockSkew = 5 * time.Minute

// Entry is one scope that must not be probed.
type Entry struct {
	Type     string    `json:"type"` // optout.Host, optout.Domain or optout.Prefix
	Value    string    `json:"value"`
	Added    time.Time `json:"added"`
	Ref      string    `json:"ref,omitempty"`
	Verified bool      `json:"verified"`
}

// List is the deny list.
type List struct {
	Serial   uint64    `json:"serial"`
	IssuedAt time.Time `json:"issued_at"`
	Entries  []Entry   `json:"entries"`
}

// Signed is what the publisher writes and the hosts fetch: the canonical list
// bytes and the DER signature over their SHA-384 digest, in one object so the
// two can never be read out of step.
type Signed struct {
	List      []byte `json:"list"`
	Signature []byte `json:"signature"`
	KeyID     string `json:"key_id,omitempty"`
}

func (l *List) normalise() {
	l.IssuedAt = l.IssuedAt.UTC().Truncate(time.Second)
	if l.Entries == nil {
		l.Entries = []Entry{}
	}
	for i := range l.Entries {
		l.Entries[i].Added = l.Entries[i].Added.UTC().Truncate(time.Second)
	}
	slices.SortFunc(l.Entries, func(a, b Entry) int {
		if c := strings.Compare(a.Type, b.Type); c != 0 {
			return c
		}
		return strings.Compare(a.Value, b.Value)
	})
}

// Canonical returns the list in canonical JSON: sorted keys, no whitespace,
// entries sorted by type and value, times in UTC to the second.
func (l *List) Canonical() ([]byte, error) {
	c := *l
	c.Entries = slices.Clone(l.Entries)
	c.normalise()
	b, err := json.Marshal(&c)
	if err != nil {
		return nil, err
	}
	var generic any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&generic); err != nil {
		return nil, err
	}
	return json.Marshal(generic) // map keys are emitted sorted
}

// Validate checks entry types, values and uniqueness.
func (l *List) Validate() error {
	seen := map[string]bool{}
	for _, e := range l.Entries {
		if err := validEntry(e); err != nil {
			return err
		}
		k := e.Type + "\x00" + e.Value
		if seen[k] {
			return fmt.Errorf("deny list: duplicate entry %s %s", e.Type, e.Value)
		}
		seen[k] = true
	}
	return nil
}

func validEntry(e Entry) error {
	switch e.Type {
	case optout.Host, optout.Domain:
		n, err := optout.NormalizeName(e.Value)
		if err != nil || n != e.Value {
			return fmt.Errorf("deny list: bad %s entry %q", e.Type, e.Value)
		}
	case optout.Prefix:
		p, err := netip.ParsePrefix(e.Value)
		if err != nil || p.Masked() != p || p.String() != e.Value {
			return fmt.Errorf("deny list: bad prefix entry %q", e.Value)
		}
	default:
		return fmt.Errorf("deny list: unknown entry type %q", e.Type)
	}
	return nil
}

// Signer signs a SHA-384 digest with ECDSA P-384 and returns a DER signature.
// In production this is KMS (key spec ECC_NIST_P384, algorithm ECDSA_SHA_384,
// message type DIGEST, so lists larger than KMS's 4 KB raw-message limit sign
// the same way).
type Signer interface {
	SignDigest(ctx context.Context, digest []byte) ([]byte, error)
}

// Sign canonicalises, validates and signs a list.
func Sign(ctx context.Context, l *List, s Signer, keyID string) (*Signed, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	raw, err := l.Canonical()
	if err != nil {
		return nil, err
	}
	d := sha512.Sum384(raw)
	sig, err := s.SignDigest(ctx, d[:])
	if err != nil {
		return nil, fmt.Errorf("deny list: sign: %w", err)
	}
	return &Signed{List: raw, Signature: sig, KeyID: keyID}, nil
}

// Errors from Accept.
var (
	ErrSignature = errors.New("deny list: bad signature")
	ErrRollback  = errors.New("deny list: serial went backwards")
	ErrStale     = errors.New("deny list: older than 24 hours")
	ErrFuture    = errors.New("deny list: issued in the future")
)

// Accept verifies a fetched list against the public key built into the image.
func Accept(raw, sig []byte, pub *ecdsa.PublicKey, lastSerial uint64, now time.Time) (*List, error) {
	l, err := Verify(raw, sig, pub)
	if err != nil {
		return nil, err
	}
	if l.Serial < lastSerial {
		return nil, fmt.Errorf("%w: %d is below %d", ErrRollback, l.Serial, lastSerial)
	}
	if l.IssuedAt.After(now.Add(MaxClockSkew)) {
		return nil, ErrFuture
	}
	if now.Sub(l.IssuedAt) > MaxAge {
		return nil, ErrStale
	}
	return l, nil
}

// Verify checks the signature, the canonical form and the entries, but not the
// list's age or serial. The publisher uses it to read the list it is replacing.
func Verify(raw, sig []byte, pub *ecdsa.PublicKey) (*List, error) {
	digest := sha512.Sum384(raw)
	if pub == nil || !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return nil, ErrSignature
	}
	var l List
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&l); err != nil {
		return nil, fmt.Errorf("deny list: %w", err)
	}
	if c, err := l.Canonical(); err != nil || !bytes.Equal(c, raw) {
		return nil, errors.New("deny list: not in canonical form")
	}
	if err := l.Validate(); err != nil {
		return nil, err
	}
	return &l, nil
}

// Matches reports whether a name falls under a host or domain entry of the
// list's index.
func matchName(hosts, domains map[string]bool, name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if hosts[name] {
		return true
	}
	for n := name; ; {
		if domains[n] {
			return true
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			return false
		}
		n = n[i+1:]
	}
}
