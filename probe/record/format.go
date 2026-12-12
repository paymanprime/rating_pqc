package record

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// FormatVersion is the record format's version.
const FormatVersion = 1

// Record is one stored handshake (Stage 2 plan, table "One record"). It holds
// nothing about who asked for the check.
type Record struct {
	V        int    `json:"v"`
	Target   Target `json:"target"`
	Claim    Claim  `json:"claim"`
	ToServer []byte `json:"to_server"` // raw TCP payload, client to server, up to the client's Finished
	ToClient []byte `json:"to_client"` // server to client
	KeyLog   string `json:"keylog"`    // the two handshake traffic secrets, key-log format
}

// Target is where and when the handshake happened, and with which prober.
type Target struct {
	Host          string    `json:"host"`
	Addr          string    `json:"addr"`
	Port          int       `json:"port"`
	Region        string    `json:"region"`
	ProberVersion string    `json:"prober_version"`
	ObservedAt    time.Time `json:"observed_at"`
}

// Claim is what the rating pipeline concluded from the connection.
type Claim struct {
	Group   uint16 `json:"group"`
	Version uint16 `json:"version"`
	Chain   string `json:"chain_sha256"` // ChainFingerprint of the certificates as served
}

// ChainFingerprint is the SHA-256 over the concatenated SHA-256 of each
// certificate, in the order served.
func ChainFingerprint(ders [][]byte) string {
	h := sha256.New()
	for _, d := range ders {
		s := sha256.Sum256(d)
		h.Write(s[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Encode returns the bytes to store and their digest: the SHA-256 of exactly
// those bytes, cited by the results row and used as the object's name.
func (r *Record) Encode() ([]byte, string, error) {
	if r.V == 0 {
		r.V = FormatVersion
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, "", err
	}
	d := sha256.Sum256(b)
	return b, hex.EncodeToString(d[:]), nil
}

// Decode parses stored bytes and checks them against the digest they are filed under.
func Decode(b []byte, digest string) (*Record, error) {
	d := sha256.Sum256(b)
	if hex.EncodeToString(d[:]) != digest {
		return nil, errors.New("record: object does not match its digest")
	}
	var r Record
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("record: %w", err)
	}
	if r.V != FormatVersion {
		return nil, fmt.Errorf("record: format version %d", r.V)
	}
	return &r, nil
}

// Kinds of record, which decide retention: free-check records expire with
// the check after 30 days (Stage 1's purge rule); R1's retention is Stage 3's.
const (
	KindFree = "free"
	KindR1   = "r1"
)

// Key is where a record is stored in the results bucket.
func Key(kind, digest string) string { return "records/" + kind + "/" + digest + ".json" }

var keyRE = regexp.MustCompile(`^records/(free|r1)/([0-9a-f]{64})\.json$`)

// ParseKey splits a record key.
func ParseKey(key string) (kind, digest string, err error) {
	m := keyRE.FindStringSubmatch(key)
	if m == nil {
		return "", "", fmt.Errorf("record: key %q", key)
	}
	return m[1], m[2], nil
}

// ErrClaim marks a record that verifies but does not prove what it claims.
var ErrClaim = errors.New("record: claim differs from the verified handshake")

// Check verifies a record and compares its claim with what the handshake
// proves. ErrUnsupported is returned, with the partial result, when the
// checker cannot check the signature or suite.
func Check(r *Record) (*Result, error) {
	if bad := UnexpectedKeyLogLines(r.KeyLog); len(bad) > 0 {
		return nil, fmt.Errorf("record: key log holds %v; only handshake secrets may be stored", bad)
	}
	res, err := Verify(r.ToServer, r.ToClient, r.KeyLog)
	if err != nil {
		return res, err
	}
	var ders [][]byte
	for _, c := range res.Chain {
		ders = append(ders, c.Raw)
	}
	switch {
	case res.Group != r.Claim.Group:
		return res, fmt.Errorf("%w: group 0x%04X verified, 0x%04X claimed", ErrClaim, res.Group, r.Claim.Group)
	case r.Claim.Version != 0x0304:
		return res, fmt.Errorf("%w: version 0x%04X claimed for a TLS 1.3 record", ErrClaim, r.Claim.Version)
	case ChainFingerprint(ders) != r.Claim.Chain:
		return res, fmt.Errorf("%w: chain", ErrClaim)
	}
	return res, nil
}
