package tlsprobe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"sync"
)

// TranscriptLimit is how much of each direction a probe keeps.
const TranscriptLimit = 16 << 10

// recorder wraps a connection and keeps the first TranscriptLimit bytes in
// each direction.
type recorder struct {
	net.Conn
	mu      sync.Mutex
	in, out []byte
}

func (r *recorder) Read(b []byte) (int, error) {
	n, err := r.Conn.Read(b)
	r.mu.Lock()
	r.in = keep(r.in, b[:n])
	r.mu.Unlock()
	return n, err
}

func (r *recorder) Write(b []byte) (int, error) {
	n, err := r.Conn.Write(b)
	r.mu.Lock()
	r.out = keep(r.out, b[:n])
	r.mu.Unlock()
	return n, err
}

func keep(dst, b []byte) []byte {
	if room := TranscriptLimit - len(dst); room > 0 {
		if len(b) > room {
			b = b[:room]
		}
		dst = append(dst, b...)
	}
	return dst
}

func (r *recorder) transcript() (in, out []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.in...), append([]byte(nil), r.out...)
}

// hrrRandom is the ServerHello.random value that marks a HelloRetryRequest
// (RFC 8446 section 4.1.3).
var hrrRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// Flight is what the server's plaintext records say, independently of the
// TLS library: in TLS 1.3 the ServerHello (and any HelloRetryRequest) is in
// the clear, and in TLS 1.2 so is the ServerKeyExchange that names the group.
type Flight struct {
	Version  uint16 `json:"version,omitempty"`   // negotiated, from supported_versions or the ServerHello
	Cipher   uint16 `json:"cipher,omitempty"`    // from the final ServerHello
	Group    uint16 `json:"group,omitempty"`     // from the final key_share or the ServerKeyExchange
	HRR      bool   `json:"hrr,omitempty"`       // a HelloRetryRequest was sent
	HRRGroup uint16 `json:"hrr_group,omitempty"` // the group it asked for
	Alert    int    `json:"alert"`               // first plaintext alert description, or -1
}

// Record content types and handshake message types.
const (
	recAlert             = 21
	recHandshake         = 22
	hsServerHello        = 2
	hsServerKeyEx        = 12
	extSupportedVersions = 0x002B
	extKeyShare          = 0x0033
)

var errShort = errors.New("transcript: truncated")

// ParseServerFlight reads the server's side of a transcript. It stops at the
// first record that is encrypted: application data, or anything after the
// server's ChangeCipherSpec in TLS 1.2. In TLS 1.3 the compatibility
// ChangeCipherSpec is skipped, because a second ServerHello can follow a
// HelloRetryRequest. It never panics on hostile input.
func ParseServerFlight(in []byte) (Flight, error) {
	f := Flight{Alert: -1}
	var hs []byte // plaintext handshake bytes not yet parsed
	sawHello, tls12 := false, false
	for len(in) >= 5 {
		typ := in[0]
		n := int(binary.BigEndian.Uint16(in[3:5]))
		if len(in) < 5+n {
			break
		}
		body := in[5 : 5+n]
		in = in[5+n:]
		switch typ {
		case recAlert:
			if len(body) >= 2 && f.Alert < 0 {
				f.Alert = int(body[1])
			}
			continue
		case 20: // change_cipher_spec
			if tls12 {
				return f, nil
			}
			continue
		case recHandshake:
		default:
			return finish(f, sawHello)
		}
		hs = append(hs, body...)
		for len(hs) >= 4 {
			mt := hs[0]
			l := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) < 4+l {
				break
			}
			msg := hs[4 : 4+l]
			hs = hs[4+l:]
			switch mt {
			case hsServerHello:
				sh, err := parseServerHello(msg)
				if err != nil {
					return f, err
				}
				sawHello = true
				if sh.hrr {
					f.HRR, f.HRRGroup = true, sh.group
					continue
				}
				f.Version, f.Cipher = sh.version, sh.cipher
				if sh.group != 0 {
					f.Group = sh.group
				}
				if f.Version >= 0x0304 {
					return f, nil // everything after this ServerHello is encrypted
				}
				tls12 = true
			case hsServerKeyEx:
				// ECDHE parameters: curve_type 3 (named_curve), then the group.
				if len(msg) >= 3 && msg[0] == 3 {
					f.Group = binary.BigEndian.Uint16(msg[1:3])
				}
			}
		}
	}
	return finish(f, sawHello)
}

func finish(f Flight, sawHello bool) (Flight, error) {
	if !sawHello && f.Alert < 0 {
		return f, errShort
	}
	return f, nil
}

type serverHello struct {
	version, cipher, group uint16
	hrr                    bool
}

func parseServerHello(m []byte) (serverHello, error) {
	var sh serverHello
	if len(m) < 2+32+1 {
		return sh, errShort
	}
	sh.version = binary.BigEndian.Uint16(m)
	sh.hrr = bytes.Equal(m[2:34], hrrRandom)
	m = m[34:]
	sid := int(m[0])
	if len(m) < 1+sid+2+1 {
		return sh, errShort
	}
	m = m[1+sid:]
	sh.cipher = binary.BigEndian.Uint16(m)
	m = m[3:] // cipher suite and compression method
	if len(m) < 2 {
		return sh, nil // no extensions: TLS 1.2 or earlier
	}
	n := int(binary.BigEndian.Uint16(m))
	m = m[2:]
	if len(m) < n {
		return sh, errShort
	}
	m = m[:n]
	for len(m) >= 4 {
		typ := binary.BigEndian.Uint16(m)
		l := int(binary.BigEndian.Uint16(m[2:]))
		if len(m) < 4+l {
			return sh, errShort
		}
		data := m[4 : 4+l]
		m = m[4+l:]
		switch typ {
		case extSupportedVersions:
			if len(data) >= 2 {
				sh.version = binary.BigEndian.Uint16(data)
			}
		case extKeyShare:
			if len(data) >= 2 { // ServerHello: group then key; HelloRetryRequest: group only
				sh.group = binary.BigEndian.Uint16(data)
			}
		}
	}
	return sh, nil
}
