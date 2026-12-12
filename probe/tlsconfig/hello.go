package tlsconfig

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// Hello is what the golden test compares: the groups a ClientHello offers, in
// order, and the groups it sends key shares for.
type Hello struct {
	SupportedGroups []uint16 `json:"supported_groups"`
	KeyShares       []uint16 `json:"key_share"`
	Versions        []uint16 `json:"supported_versions,omitempty"`
	ServerName      string   `json:"server_name,omitempty"`
}

// Extension numbers used here (RFC 8446 and RFC 6066).
const (
	extServerName        = 0
	extSupportedGroups   = 10
	extSupportedVersions = 43
	extKeyShare          = 51
)

var errShort = errors.New("clienthello: truncated")

// reader is a bounds-checked cursor over a byte slice.
type reader struct{ b []byte }

func (r *reader) u8() (uint8, error) {
	if len(r.b) < 1 {
		return 0, errShort
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v, nil
}

func (r *reader) u16() (uint16, error) {
	if len(r.b) < 2 {
		return 0, errShort
	}
	v := binary.BigEndian.Uint16(r.b)
	r.b = r.b[2:]
	return v, nil
}

func (r *reader) bytes(n int) ([]byte, error) {
	if n < 0 || len(r.b) < n {
		return nil, errShort
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v, nil
}

func (r *reader) vec8() ([]byte, error) {
	n, err := r.u8()
	if err != nil {
		return nil, err
	}
	return r.bytes(int(n))
}

func (r *reader) vec16() ([]byte, error) {
	n, err := r.u16()
	if err != nil {
		return nil, err
	}
	return r.bytes(int(n))
}

// ParseClientHelloMessage parses a ClientHello handshake message (starting at the
// handshake type byte) and returns the lists the golden test compares.
func ParseClientHelloMessage(msg []byte) (Hello, error) {
	var h Hello
	r := &reader{msg}
	typ, err := r.u8()
	if err != nil {
		return h, err
	}
	if typ != 1 {
		return h, fmt.Errorf("clienthello: handshake type %d", typ)
	}
	if len(r.b) < 3 {
		return h, errShort
	}
	n := int(r.b[0])<<16 | int(r.b[1])<<8 | int(r.b[2])
	r.b = r.b[3:]
	body, err := r.bytes(n)
	if err != nil {
		return h, err
	}
	if len(r.b) != 0 {
		return h, errors.New("clienthello: trailing bytes after message")
	}
	b := &reader{body}
	if _, err := b.bytes(2 + 32); err != nil { // legacy_version, random
		return h, err
	}
	if _, err := b.vec8(); err != nil { // legacy_session_id
		return h, err
	}
	if _, err := b.vec16(); err != nil { // cipher_suites
		return h, err
	}
	if _, err := b.vec8(); err != nil { // legacy_compression_methods
		return h, err
	}
	if len(b.b) == 0 {
		return h, nil // no extensions
	}
	exts, err := b.vec16()
	if err != nil {
		return h, err
	}
	if len(b.b) != 0 {
		return h, errors.New("clienthello: trailing bytes after extensions")
	}
	seen := map[uint16]bool{}
	e := &reader{exts}
	for len(e.b) > 0 {
		typ, err := e.u16()
		if err != nil {
			return h, err
		}
		data, err := e.vec16()
		if err != nil {
			return h, err
		}
		if seen[typ] {
			return h, fmt.Errorf("clienthello: duplicate extension %d", typ)
		}
		seen[typ] = true
		d := &reader{data}
		switch typ {
		case extSupportedGroups:
			list, err := d.vec16()
			if err != nil || len(list)%2 != 0 || len(d.b) != 0 {
				return h, errors.New("clienthello: bad supported_groups")
			}
			for i := 0; i < len(list); i += 2 {
				h.SupportedGroups = append(h.SupportedGroups, binary.BigEndian.Uint16(list[i:]))
			}
		case extKeyShare:
			list, err := d.vec16()
			if err != nil || len(d.b) != 0 {
				return h, errors.New("clienthello: bad key_share")
			}
			s := &reader{list}
			for len(s.b) > 0 {
				g, err := s.u16()
				if err != nil {
					return h, err
				}
				if _, err := s.vec16(); err != nil {
					return h, err
				}
				h.KeyShares = append(h.KeyShares, g)
			}
		case extSupportedVersions:
			list, err := d.vec8()
			if err != nil || len(list)%2 != 0 || len(d.b) != 0 {
				return h, errors.New("clienthello: bad supported_versions")
			}
			for i := 0; i < len(list); i += 2 {
				h.Versions = append(h.Versions, binary.BigEndian.Uint16(list[i:]))
			}
		case extServerName:
			list, err := d.vec16()
			if err != nil {
				return h, errors.New("clienthello: bad server_name")
			}
			s := &reader{list}
			if t, err := s.u8(); err == nil && t == 0 {
				if name, err := s.vec16(); err == nil {
					h.ServerName = string(name)
				}
			}
		}
	}
	return h, nil
}

// maxHello bounds how much a capture will read; a ClientHello with every hybrid
// share is under 3 KB.
const maxHello = 1 << 16

// ReadClientHello reads TLS records from r until one complete ClientHello
// handshake message has arrived, reassembling it across records if needed.
func ReadClientHello(r io.Reader) ([]byte, error) {
	var msg []byte
	hdr := make([]byte, 5)
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			return nil, err
		}
		if hdr[0] != 22 {
			return nil, fmt.Errorf("clienthello: record type %d, want handshake", hdr[0])
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n == 0 || n > 1<<14 {
			return nil, fmt.Errorf("clienthello: record length %d", n)
		}
		frag := make([]byte, n)
		if _, err := io.ReadFull(r, frag); err != nil {
			return nil, err
		}
		msg = append(msg, frag...)
		if len(msg) > maxHello {
			return nil, errors.New("clienthello: too large")
		}
		if len(msg) >= 4 {
			want := 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3]))
			if len(msg) >= want {
				if len(msg) > want {
					return nil, errors.New("clienthello: extra handshake data")
				}
				return msg, nil
			}
		}
	}
}

// Capture starts a local listener, connects to it with cfg, and returns the
// ClientHello the client sent. The handshake is cut off after the hello, so the
// client's own error is expected and ignored.
func Capture(ctx context.Context, cfg *tls.Config) (Hello, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return Hello{}, err
	}
	defer ln.Close()
	type result struct {
		h   Hello
		err error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- result{err: err}
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		msg, err := ReadClientHello(c)
		if err != nil {
			ch <- result{err: err}
			return
		}
		h, err := ParseClientHelloMessage(msg)
		ch <- result{h, err}
	}()
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		return Hello{}, err
	}
	tc := tls.Client(conn, cfg)
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_ = tc.HandshakeContext(hctx) // fails by design once the listener closes
	_ = tc.Close()
	select {
	case r := <-ch:
		return r.h, r.err
	case <-ctx.Done():
		return Hello{}, ctx.Err()
	}
}

var supported sync.Map // tls.CurveID -> bool

// Supported reports whether the running Go release can negotiate group c. It
// asks the library itself: a client restricted to c must put c in its hello.
func Supported(c tls.CurveID) bool {
	if v, ok := supported.Load(c); ok {
		return v.(bool)
	}
	ok := supportedUncached(c)
	supported.Store(c, ok)
	return ok
}

func supportedUncached(c tls.CurveID) bool {
	h, err := Capture(context.Background(), &tls.Config{
		ServerName:         "supported.invalid",
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{c},
		InsecureSkipVerify: true, // #nosec G402 -- the connection never completes
	})
	if err != nil {
		return false
	}
	for _, g := range h.SupportedGroups {
		if g == uint16(c) {
			return true
		}
	}
	return false
}
