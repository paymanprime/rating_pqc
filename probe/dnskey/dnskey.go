// Package dnskey asks a validating resolver for a zone's DNSKEY set over TCP
// and reports the signing algorithms, and whether the resolver validated the
// answer (the AD bit). It parses only what it needs and bounds everything.
package dnskey

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Key is one DNSKEY record.
type Key struct {
	Flags     uint16 // 257: key-signing key (SEP bit set); 256: zone-signing key
	Algorithm uint8  // 8 RSA/SHA-256, 13 ECDSA P-256, 14 ECDSA P-384, 15 Ed25519, 16 Ed448
	KeyBytes  int
	Public    []byte `json:",omitempty"` // the public key field (Stage 5: RSA modulus sizes; fixed-size checks)
}

type Result struct {
	Zone      string
	Validated bool // AD bit from the validating resolver
	Keys      []Key
}

const typeDNSKEY = 48

var ErrFormat = errors.New("malformed DNS message")

// Query builds a DNSKEY query with EDNS0 and the DO bit (RFC 4035), and returns the id.
func Query(zone string) ([]byte, uint16, error) {
	var idb [2]byte
	rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	m := binary.BigEndian.AppendUint16(nil, id)
	m = append(m, 0x01, 0x20)             // RD; AD requested
	m = append(m, 0, 1, 0, 0, 0, 0, 0, 1) // one question, one additional (OPT)
	for _, l := range strings.Split(strings.TrimSuffix(zone, "."), ".") {
		if len(l) == 0 || len(l) > 63 {
			return nil, 0, fmt.Errorf("bad label in %q", zone)
		}
		m = append(m, byte(len(l)))
		m = append(m, l...)
	}
	m = append(m, 0, 0, typeDNSKEY, 0, 1)
	m = append(m, 0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0) // OPT: 4096-byte buffer, DO
	return m, id, nil
}

// skipName moves past a possibly compressed name.
func skipName(m []byte, off int) (int, error) {
	for hops := 0; hops < 128; hops++ {
		if off >= len(m) {
			return 0, ErrFormat
		}
		l := int(m[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(m) {
				return 0, ErrFormat
			}
			return off + 2, nil // a pointer ends the name in place
		case l&0xC0 != 0:
			return 0, ErrFormat
		default:
			off += 1 + l
		}
	}
	return 0, ErrFormat
}

// Parse reads the DNSKEY records in the answer section of a response to id.
func Parse(m []byte, id uint16) (*Result, error) {
	if len(m) < 12 || binary.BigEndian.Uint16(m) != id || m[2]&0x80 == 0 {
		return nil, ErrFormat
	}
	if rc := m[3] & 0x0F; rc != 0 {
		return nil, fmt.Errorf("resolver returned rcode %d", rc)
	}
	r := &Result{Validated: m[3]&0x20 != 0}
	qd, an := int(binary.BigEndian.Uint16(m[4:])), int(binary.BigEndian.Uint16(m[6:]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if off, err = skipName(m, off); err != nil || off+4 > len(m) {
			return nil, ErrFormat
		}
		off += 4
	}
	for i := 0; i < an; i++ {
		if off, err = skipName(m, off); err != nil || off+10 > len(m) {
			return nil, ErrFormat
		}
		typ, rdl := binary.BigEndian.Uint16(m[off:]), int(binary.BigEndian.Uint16(m[off+8:]))
		off += 10
		if off+rdl > len(m) {
			return nil, ErrFormat
		}
		if typ == typeDNSKEY {
			if rdl < 4 || m[off+2] != 3 { // protocol must be 3 (RFC 4034)
				return nil, ErrFormat
			}
			r.Keys = append(r.Keys, Key{Flags: binary.BigEndian.Uint16(m[off:]), Algorithm: m[off+3], KeyBytes: rdl - 4,
				Public: append([]byte(nil), m[off+4:off+rdl]...)})
		}
		off += rdl
	}
	return r, nil
}

// Lookup asks resolver (host:53) over TCP.
func Lookup(resolver, zone string, timeout time.Duration) (*Result, error) {
	q, id, err := Query(zone)
	if err != nil {
		return nil, err
	}
	c, err := net.DialTimeout("tcp", resolver, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	m := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, m); err != nil {
		return nil, err
	}
	r, err := Parse(m, id)
	if err != nil {
		return nil, err
	}
	r.Zone = zone
	return r, nil
}
