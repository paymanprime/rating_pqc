package hello

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

// Versions and cipher suites the codec can offer.
const (
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304
)

var (
	suites13 = []uint16{0x1301, 0x1302, 0x1303} // AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305
	suites12 = []uint16{0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8}
	// ECDSA P-256/P-384/P-521, RSA-PSS, RSA PKCS#1, Ed25519, ML-DSA-44/65/87.
	sigAlgs = []uint16{0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0904, 0x0905, 0x0906}
)

// Spec says exactly what one ClientHello contains.
type Spec struct {
	ServerName string
	Versions   []uint16 // offered in this order; TLS 1.2 alone means no supported_versions extension
	Groups     []Group  // supported_groups, in this order
	Shares     []Group  // key shares, in this order; empty means an empty key_share list
	ALPN       []string
	Random     *[32]byte // nil means fresh random; the Stage 4 evidence container puts the challenge here
	PadTo      int       // if set, a padding extension (RFC 7685) makes the record this many bytes

	// Used by the Stage 4 evidence container, which completes the key exchange.
	Keys         map[Group]*KeyPair // shares to send instead of fresh, discarded ones
	SessionID    *[32]byte          // fixed, so a second hello after a retry repeats it
	Cookie       []byte             // echoed from a HelloRetryRequest (RFC 9846, 4.2.2)
	CipherSuites []uint16           // TLS 1.3 suites to offer; nil means all three

	// Extra extensions are appended as given (Stage 5: trust_anchors for
	// Merkle Tree Certificate detection). None may repeat one Build writes.
	Extra []Extension

	// shareOverride replaces generated shares; tests use it to send bad keys.
	shareOverride map[Group][]byte
}

// Extension is one extension, by code point and body.
type Extension struct {
	Type uint16
	Data []byte
}

// builtIn lists the extensions Build writes itself.
var builtIn = map[uint16]bool{0: true, 10: true, 11: true, 13: true, 16: true, 21: true, 23: true, 43: true, 44: true, 45: true, 51: true, 0xff01: true}

// Suites returns the cipher suites a hello built from s offers, in order:
// the TLS 1.3 suites if TLS 1.3 is offered, then the TLS 1.2 suites if TLS 1.2 is.
func (s Spec) Suites() []uint16 {
	var out []uint16
	if s.offers(VersionTLS13) {
		if s.CipherSuites != nil {
			out = append(out, s.CipherSuites...)
		} else {
			out = append(out, suites13...)
		}
	}
	if s.offers(VersionTLS12) {
		out = append(out, suites12...)
	}
	return out
}

func (s Spec) offers(v uint16) bool {
	for _, x := range s.Versions {
		if x == v {
			return true
		}
	}
	return false
}

// Hello is a built ClientHello: the record to send and the handshake message
// that goes into a transcript.
type Hello struct {
	Record  []byte
	Message []byte
	Random  [32]byte
}

type buf struct{ b []byte }

func (w *buf) u8(v byte)              { w.b = append(w.b, v) }
func (w *buf) u16(v uint16)           { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *buf) bytes(p []byte)         { w.b = append(w.b, p...) }
func (w *buf) vec8(p []byte)          { w.u8(byte(len(p))); w.bytes(p) }
func (w *buf) vec16(p []byte)         { w.u16(uint16(len(p))); w.bytes(p) }
func (w *buf) ext(t uint16, p []byte) { w.u16(t); w.vec16(p) }

// Build encodes a ClientHello (RFC 9846, Section 4.1.2) inside one TLS record.
func Build(s Spec) (*Hello, error) {
	if len(s.Versions) == 0 || len(s.Groups) == 0 {
		return nil, errors.New("hello: no versions or groups")
	}
	tls13 := s.offers(VersionTLS13)
	for _, v := range s.Versions {
		if v != VersionTLS12 && v != VersionTLS13 {
			return nil, fmt.Errorf("hello: version 0x%04X", v)
		}
	}
	if s.PadTo > 1<<14 {
		return nil, errors.New("hello: PadTo exceeds one record")
	}
	h := &Hello{}
	if s.Random != nil {
		h.Random = *s.Random
	} else if _, err := rand.Read(h.Random[:]); err != nil {
		return nil, err
	}
	var sid [32]byte // middlebox-compatible clients send a 32-byte session ID
	if s.SessionID != nil {
		sid = *s.SessionID
	} else if _, err := rand.Read(sid[:]); err != nil {
		return nil, err
	}

	var ex buf
	if s.ServerName != "" {
		var sn buf
		sn.u8(0) // host_name
		sn.vec16([]byte(s.ServerName))
		var l buf
		l.vec16(sn.b)
		ex.ext(0, l.b)
	}
	var g buf
	for _, x := range s.Groups {
		g.u16(uint16(x))
	}
	var gl buf
	gl.vec16(g.b)
	ex.ext(10, gl.b) // supported_groups
	var sa buf
	for _, x := range sigAlgs {
		sa.u16(x)
	}
	var sal buf
	sal.vec16(sa.b)
	ex.ext(13, sal.b) // signature_algorithms
	if len(s.ALPN) > 0 {
		var a buf
		for _, p := range s.ALPN {
			a.vec8([]byte(p))
		}
		var al buf
		al.vec16(a.b)
		ex.ext(16, al.b)
	}
	if tls13 {
		var v buf
		for _, x := range s.Versions {
			v.u16(x)
		}
		var vl buf
		vl.vec8(v.b)
		ex.ext(43, vl.b)         // supported_versions
		ex.ext(45, []byte{1, 1}) // psk_key_exchange_modes: psk_dhe_ke
		var ks buf
		for _, x := range s.Shares {
			share, ok := s.shareOverride[x]
			if kp := s.Keys[x]; !ok && kp != nil {
				share, ok = kp.Public, true
			}
			if !ok {
				var err error
				if share, err = Share(x); err != nil {
					return nil, err
				}
			}
			ks.u16(uint16(x))
			ks.vec16(share)
		}
		var ksl buf
		ksl.vec16(ks.b)
		ex.ext(51, ksl.b) // key_share; an empty list asks the server to choose by retry (RFC 8446, 4.2.8)
		if len(s.Cookie) > 0 {
			var ck buf
			ck.vec16(s.Cookie)
			ex.ext(44, ck.b) // cookie, echoed (RFC 9846, 4.2.2)
		}
	} else {
		ex.ext(11, []byte{1, 0})  // ec_point_formats: uncompressed
		ex.ext(23, nil)           // extended_master_secret
		ex.ext(0xff01, []byte{0}) // renegotiation_info, empty
	}

	seenExtra := map[uint16]bool{}
	for _, e := range s.Extra {
		if builtIn[e.Type] || seenExtra[e.Type] || len(e.Data) > 1<<12 {
			return nil, fmt.Errorf("hello: extra extension %d repeats one already sent or is too long", e.Type)
		}
		seenExtra[e.Type] = true
		ex.ext(e.Type, e.Data)
	}

	if s.PadTo > 0 { // body so far: 2+32+1+32 + 2+len(cs) + 2 + 2+len(ext); record adds 5+4
		csLen := 2 * len(s.Suites())
		cur := 5 + 4 + 2 + 32 + 1 + 32 + 2 + csLen + 2 + 2 + len(ex.b)
		need := s.PadTo - cur - 4 // the padding extension's own header is 4 bytes
		if need < 0 {
			return nil, errors.New("hello: PadTo smaller than the hello")
		}
		ex.ext(21, make([]byte, need))
	}

	var body buf
	body.u16(VersionTLS12) // legacy_version
	body.bytes(h.Random[:])
	body.vec8(sid[:])
	var cs buf
	for _, x := range s.Suites() {
		cs.u16(x)
	}
	body.vec16(cs.b)
	body.vec8([]byte{0}) // legacy_compression_methods: null
	body.vec16(ex.b)

	msg := []byte{1, byte(len(body.b) >> 16), byte(len(body.b) >> 8), byte(len(body.b))}
	msg = append(msg, body.b...)
	if len(msg) > 1<<14 {
		return nil, errors.New("hello: ClientHello exceeds one record")
	}
	rec := []byte{22, 0x03, 0x01, byte(len(msg) >> 8), byte(len(msg))}
	h.Message = msg
	h.Record = append(rec, msg...)
	return h, nil
}
