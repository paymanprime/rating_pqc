// Package mtc detects whether a TLS server can present a Merkle Tree
// Certificate (MTC). Servers present MTCs only to clients that ask with the
// trust_anchors extension, and fall back to X.509 otherwise, so a plain probe
// never sees one. The detector asks in two steps:
//
//  1. send trust_anchors with an empty request list; a server that has
//     certification paths with trust anchor IDs must list them in
//     EncryptedExtensions (draft-ietf-tls-trust-anchor-ids-06, Section 5);
//  2. if a listed ID belongs to a known MTC CA, connect again requesting only
//     that ID, and read the leaf the server sends.
//
// A leaf is an MTC when its signature algorithm is id-alg-mtcProof
// (draft-ietf-plants-merkle-tree-certs-09). Both drafts may change before they
// are RFCs, so the code point and the CA list are configuration.
package mtc

import (
	"context"
	"crypto/rand"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/probe/e4tls"
	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/record"
)

// OIDMTCProof is id-alg-mtcProof, 1.3.6.1.5.5.7.6.67.
var OIDMTCProof = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}

// Config is what the drafts leave open.
type Config struct {
	ExtType uint16   // trust_anchors code point; "TBD" in the draft
	MTCCAs  []string // CA IDs of MTC CAs, as relative OIDs such as "32473.100"
}

// Configured reports whether detection can run: the extension's code point
// is known and at least one MTC CA is listed.
func (c Config) Configured() bool { return c.ExtType != 0 && len(c.MTCCAs) > 0 }

// ParseConfig reads "ext=0xNNNN;cas=ID,ID,..." (PQR_MTC). An empty string is
// an unconfigured detector: until IANA assigns trust_anchors a code point
// and the browsers publish MTC CAs, nothing is probed.
func ParseConfig(s string) (Config, error) {
	var c Config
	if strings.TrimSpace(s) == "" {
		return c, nil
	}
	for _, part := range strings.Split(s, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return c, fmt.Errorf("mtc: %q is not key=value", part)
		}
		switch k {
		case "ext":
			n, err := strconv.ParseUint(v, 0, 16)
			if err != nil || n == 0 {
				return c, fmt.Errorf("mtc: extension code point %q", v)
			}
			c.ExtType = uint16(n)
		case "cas":
			for _, id := range strings.Split(v, ",") {
				id = strings.TrimSpace(id)
				if _, err := EncodeRelOID(id); err != nil || id == "" {
					return c, fmt.Errorf("mtc: CA ID %q", id)
				}
				c.MTCCAs = append(c.MTCCAs, id)
			}
		default:
			return c, fmt.Errorf("mtc: unknown key %q", k)
		}
	}
	if !c.Configured() {
		return c, errors.New("mtc: both ext and cas are needed")
	}
	return c, nil
}

// RelOID decodes the binary form of a trust anchor ID (the contents octets of
// a RELATIVE-OID) into dotted text.
func RelOID(b []byte) (string, error) {
	if len(b) == 0 || len(b) > 32 {
		return "", errors.New("trust anchor ID must be 1 to 32 bytes")
	}
	var arcs []string
	var v uint64
	start := true
	for i, c := range b {
		if start && c == 0x80 {
			return "", errors.New("non-minimal arc")
		}
		start = false
		if v > (1<<57)-1 {
			return "", errors.New("arc too large")
		}
		v = v<<7 | uint64(c&0x7f)
		if c&0x80 == 0 {
			arcs = append(arcs, strconv.FormatUint(v, 10))
			v, start = 0, true
		} else if i == len(b)-1 {
			return "", errors.New("truncated arc")
		}
	}
	return strings.Join(arcs, "."), nil
}

// EncodeRelOID is the inverse of RelOID.
func EncodeRelOID(s string) ([]byte, error) {
	var out []byte
	for _, a := range strings.Split(s, ".") {
		v, err := strconv.ParseUint(a, 10, 63)
		if err != nil {
			return nil, err
		}
		var tmp []byte
		tmp = append(tmp, byte(v&0x7f))
		for v >>= 7; v > 0; v >>= 7 {
			tmp = append([]byte{byte(v&0x7f) | 0x80}, tmp...)
		}
		out = append(out, tmp...)
	}
	if len(out) > 32 {
		return nil, errors.New("trust anchor ID longer than 32 bytes")
	}
	return out, nil
}

// Request builds the ClientHello extension body: RequestedTrustAnchorList,
// a 16-bit-length list of 8-bit-length IDs. An empty list is allowed.
func Request(ids [][]byte) []byte {
	var l []byte
	for _, id := range ids {
		l = append(l, byte(len(id)))
		l = append(l, id...)
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(l))), l...)
}

// Available reads AvailableTrustAnchorList from an EncryptedExtensions
// message, if the server sent the extension.
func Available(ee []byte, extType uint16) ([]string, bool, error) {
	if len(ee) < 6 || ee[0] != 8 {
		return nil, false, errors.New("not an EncryptedExtensions message")
	}
	b := ee[4:]
	n := int(binary.BigEndian.Uint16(b))
	if len(b) < 2+n {
		return nil, false, errors.New("EncryptedExtensions truncated")
	}
	b = b[2 : 2+n]
	for len(b) >= 4 {
		t, l := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+l {
			return nil, false, errors.New("extension truncated")
		}
		body := b[4 : 4+l]
		b = b[4+l:]
		if t != extType {
			continue
		}
		if len(body) < 2 || int(binary.BigEndian.Uint16(body)) != len(body)-2 || len(body) == 2 {
			return nil, true, errors.New("AvailableTrustAnchorList malformed or empty")
		}
		var ids []string
		for x := body[2:]; len(x) > 0; {
			k := int(x[0])
			if k == 0 || len(x) < 1+k {
				return nil, true, errors.New("trust anchor ID malformed")
			}
			id, err := RelOID(x[1 : 1+k])
			if err != nil {
				return nil, true, err
			}
			ids = append(ids, id)
			x = x[1+k:]
		}
		return ids, true, nil
	}
	return nil, false, nil
}

// Leaf is what the detector learns from a leaf certificate.
type Leaf struct {
	MTC       bool   `json:"mtc"`
	SigAlg    string `json:"sig_alg"`              // dotted OID of the outer signature algorithm
	LogNumber uint64 `json:"log_number,omitempty"` // MTC only: serial >> 48
	Index     uint64 `json:"index,omitempty"`      // MTC only: serial & (2^48 - 1)
}

// Classify reads only the outer structure of a certificate, so it works on
// MTCs, whose signature field holds an inclusion proof that X.509 libraries
// do not expect.
func Classify(der []byte) (Leaf, error) {
	var c struct {
		TBS    asn1.RawValue
		SigAlg struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		Sig asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &c)
	if err != nil || len(rest) != 0 {
		return Leaf{}, errors.New("certificate does not parse")
	}
	var tbs struct {
		Version asn1.RawValue `asn1:"optional,explicit,tag:0"`
		Serial  *big.Int
		SigAlg  struct {
			Algorithm asn1.ObjectIdentifier
		}
	}
	if _, err := asn1.UnmarshalWithParams(c.TBS.FullBytes, &tbs, ""); err != nil {
		// The rest of the TBSCertificate is not read; a trailing-data error is expected.
		var se asn1.StructuralError
		if !errors.As(err, &se) && !strings.Contains(err.Error(), "trailing") {
			return Leaf{}, fmt.Errorf("TBSCertificate: %w", err)
		}
	}
	l := Leaf{SigAlg: c.SigAlg.Algorithm.String()}
	if !c.SigAlg.Algorithm.Equal(OIDMTCProof) {
		return l, nil
	}
	if !tbs.SigAlg.Algorithm.Equal(OIDMTCProof) {
		return l, errors.New("MTC: inner and outer signature algorithms differ")
	}
	if tbs.Serial == nil || tbs.Serial.Sign() <= 0 || tbs.Serial.BitLen() > 64 || tbs.Serial.Cmp(new(big.Int).Lsh(big.NewInt(1), 48)) < 0 {
		return l, errors.New("MTC: serial number outside [2^48, 2^64-1]")
	}
	s := tbs.Serial.Uint64()
	l.MTC, l.LogNumber, l.Index = true, s>>48, s&(1<<48-1)
	return l, nil
}

// Result is the detector's finding for one endpoint.
type Result struct {
	Asked     bool     `json:"asked"`               // the server answered a handshake that carried trust_anchors
	Available []string `json:"available,omitempty"` // trust anchor IDs the server listed
	MTCCA     string   `json:"mtc_ca,omitempty"`    // the known MTC CA among them, if any
	Requested string   `json:"requested,omitempty"` // the ID asked for in the second handshake
	Leaf      *Leaf    `json:"leaf,omitempty"`      // the leaf sent when we requested that ID
}

// Found reports an MTC served on request.
func (r *Result) Found() bool { return r != nil && r.Leaf != nil && r.Leaf.MTC }

// Dialer runs one handshake with the given trust_anchors request and returns
// the EncryptedExtensions message and the leaf. Tests replace it.
type Dialer func(req [][]byte) (ee, leaf []byte, err error)

// Detect runs the two steps.
func Detect(cfg Config, dial Dialer) (*Result, error) {
	ee, _, err := dial(nil)
	if err != nil {
		return nil, err
	}
	r := &Result{Asked: true}
	ids, _, err := Available(ee, cfg.ExtType)
	if err != nil {
		return r, err
	}
	r.Available = ids
	for _, id := range ids {
		for _, ca := range cfg.MTCCAs {
			if id == ca || strings.HasPrefix(id, ca+".") { // the CA itself, or one of its logs or landmarks
				r.MTCCA, r.Requested = ca, id
				bin, err := EncodeRelOID(id)
				if err != nil {
					return r, err
				}
				_, leaf, err := dial([][]byte{bin})
				if err != nil {
					return r, fmt.Errorf("second handshake: %w", err)
				}
				l, err := Classify(leaf)
				if err != nil {
					return r, err
				}
				r.Leaf = &l
				return r, nil
			}
		}
	}
	return r, nil
}

// ConnDialer is the production Dialer: each handshake opens a connection
// with dial (the probes' guarded dialer), sends our own ClientHello with
// trust_anchors, and reads the server's flight with record.Inspect. Nothing
// is verified: a detection is a finding, not evidence.
func ConnDialer(ctx context.Context, dial func(context.Context) (net.Conn, error), name string, cfg Config, timeout time.Duration) Dialer {
	return func(req [][]byte) ([]byte, []byte, error) {
		c, err := dial(ctx)
		if err != nil {
			return nil, nil, err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(timeout))
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, nil, err
		}
		rec, err := e4tls.ProveConnExt(c, name, random, []hello.Extension{{Type: cfg.ExtType, Data: Request(req)}})
		if err != nil {
			return nil, nil, err
		}
		ee, certs, err := record.Inspect(rec.ToServer, rec.ToClient, string(rec.KeyLog))
		if err != nil {
			return nil, nil, err
		}
		if len(certs) == 0 {
			return nil, nil, errors.New("no certificate")
		}
		return ee, certs[0], nil
	}
}

// TCPDialer dials addr directly: tests and the lab.
func TCPDialer(addr, name string, cfg Config, timeout time.Duration) Dialer {
	return ConnDialer(context.Background(), func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	}, name, cfg, timeout)
}
