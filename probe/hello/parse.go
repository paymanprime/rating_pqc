package hello

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Kind is what the server's first flight turned out to be.
type Kind int

const (
	KindServerHello Kind = iota + 1
	KindHelloRetryRequest
	KindAlert
)

// hrrRandom is SHA-256("HelloRetryRequest"), which marks a HelloRetryRequest (RFC 8446, 4.1.3).
var hrrRandom = []byte{0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C}

// Flight is the parsed first answer from a server.
type Flight struct {
	Kind        Kind
	Version     uint16 // negotiated: supported_versions if present, else legacy_version
	Suite       uint16
	Group       Group  // ServerHello key share group, or the group a HelloRetryRequest asks for
	ServerShare []byte // ServerHello only
	Downgrade   bool   // TLS 1.2 chosen by a server whose random carries the TLS 1.3 downgrade sentinel
	AlertLevel  byte
	AlertDesc   byte
	Cookie      bool // a HelloRetryRequest carried a cookie
	Extensions  []uint16
	Message     []byte // the ServerHello or HelloRetryRequest handshake message, for transcripts
}

// ErrProtocol marks answers that break the protocol, as opposed to I/O errors.
var ErrProtocol = errors.New("hello: protocol error")

func perr(f string, a ...any) error { return fmt.Errorf("%w: "+f, append([]any{ErrProtocol}, a...)...) }

const maxFlight = 1 << 16

// Read consumes records until it has the first handshake message or an alert.
func Read(r io.Reader) (*Flight, error) {
	var hs []byte
	total := 0
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		total += 5 + n
		if n > 1<<14+256 || total > maxFlight {
			return nil, perr("record of %d bytes", n)
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
		switch hdr[0] {
		case 21: // alert
			if n != 2 {
				return nil, perr("alert of %d bytes", n)
			}
			return &Flight{Kind: KindAlert, AlertLevel: body[0], AlertDesc: body[1]}, nil
		case 22: // handshake
			hs = append(hs, body...)
			if len(hs) >= 4 {
				ml := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
				if ml > maxFlight {
					return nil, perr("handshake message of %d bytes", ml)
				}
				if len(hs) >= 4+ml {
					return parseServerHello(hs[:4+ml])
				}
			}
		case 20: // change_cipher_spec before any handshake message is not allowed
			return nil, perr("change_cipher_spec before ServerHello")
		default:
			return nil, perr("record type %d", hdr[0])
		}
	}
}

type rd struct {
	b   []byte
	bad bool
}

func (r *rd) take(n int) []byte {
	if r.bad || n > len(r.b) {
		r.bad = true
		return nil
	}
	p := r.b[:n]
	r.b = r.b[n:]
	return p
}
func (r *rd) u8() int {
	p := r.take(1)
	if p == nil {
		return 0
	}
	return int(p[0])
}
func (r *rd) u16() int {
	p := r.take(2)
	if p == nil {
		return 0
	}
	return int(binary.BigEndian.Uint16(p))
}

func parseServerHello(msg []byte) (*Flight, error) {
	if msg[0] != 2 {
		return nil, perr("first handshake message has type %d, want ServerHello", msg[0])
	}
	r := &rd{b: msg[4:]}
	f := &Flight{Message: msg}
	f.Version = uint16(r.u16())
	random := r.take(32)
	sid := r.u8()
	r.take(sid)
	f.Suite = uint16(r.u16())
	if r.u8() != 0 {
		return nil, perr("compression method not null")
	}
	if r.bad || sid > 32 {
		return nil, perr("truncated or malformed ServerHello")
	}
	f.Kind = KindServerHello
	if bytes.Equal(random, hrrRandom) {
		f.Kind = KindHelloRetryRequest
	}
	if len(r.b) == 0 { // a TLS 1.2 ServerHello may have no extensions
		f.Downgrade = bytes.HasPrefix(random[24:], []byte("DOWNGRD"))
		return f, nil
	}
	ext := &rd{b: r.take(r.u16())}
	if r.bad || len(r.b) != 0 {
		return nil, perr("extension block length")
	}
	seen := map[uint16]bool{}
	for len(ext.b) > 0 && !ext.bad {
		t := uint16(ext.u16())
		data := &rd{b: ext.take(ext.u16())}
		if ext.bad {
			break
		}
		if seen[t] {
			return nil, perr("duplicate extension %d", t)
		}
		seen[t] = true
		f.Extensions = append(f.Extensions, t)
		switch t {
		case 43: // supported_versions: selected_version
			f.Version = uint16(data.u16())
		case 51: // key_share
			if f.Kind == KindHelloRetryRequest {
				f.Group = Group(data.u16())
			} else {
				f.Group = Group(data.u16())
				f.ServerShare = data.take(data.u16())
			}
		case 44: // cookie, in a HelloRetryRequest
			f.Cookie = true
			continue
		default: // extensions the codec does not interpret are recorded, not parsed
			continue
		}
		if data.bad || len(data.b) != 0 {
			return nil, perr("malformed extension %d", t)
		}
	}
	if ext.bad {
		return nil, perr("truncated extensions")
	}
	if f.Version != VersionTLS13 {
		f.Downgrade = bytes.HasPrefix(random[24:], []byte("DOWNGRD"))
	}
	if f.Kind == KindHelloRetryRequest && f.Version != VersionTLS13 {
		return nil, perr("HelloRetryRequest for version 0x%04X", f.Version)
	}
	if f.Version == VersionTLS13 && f.Kind == KindServerHello {
		want, known := Sizes[f.Group]
		if f.Group == 0 {
			return nil, perr("TLS 1.3 ServerHello without key_share")
		}
		if known && len(f.ServerShare) != want[1] {
			return nil, perr("server share for %v is %d bytes, want %d", f.Group, len(f.ServerShare), want[1])
		}
	}
	return f, nil
}

// Check applies what the offer allows: the version, suite and group must be ones
// we offered, and a retry must ask for a group we offered but did not share. A
// retry that carries only a cookie names no group and is allowed.
func Check(f *Flight, s Spec) error {
	if f.Kind == KindAlert {
		return nil
	}
	in := func(g Group, gs []Group) bool {
		for _, x := range gs {
			if x == g {
				return true
			}
		}
		return false
	}
	okv := false
	for _, v := range s.Versions {
		okv = okv || v == f.Version
	}
	if !okv {
		return perr("version 0x%04X not offered", f.Version)
	}
	oks := false
	for _, c := range s.Suites() {
		oks = oks || c == f.Suite
	}
	if !oks {
		return perr("cipher suite 0x%04X not offered", f.Suite)
	}
	if f.Version == VersionTLS13 {
		if f.Kind == KindHelloRetryRequest && f.Group == 0 && f.Cookie {
			return nil
		}
		if !in(f.Group, s.Groups) {
			return perr("group %v not offered", f.Group)
		}
		if f.Kind == KindHelloRetryRequest && in(f.Group, s.Shares) {
			return perr("retry asks for %v, which was already shared", f.Group)
		}
		if f.Kind == KindServerHello && !in(f.Group, s.Shares) {
			return perr("ServerHello uses %v, for which no share was sent", f.Group)
		}
	}
	return nil
}
