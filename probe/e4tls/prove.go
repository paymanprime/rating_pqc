// Package e4tls produces and checks signed-handshake evidence (grade E4) for
// TLS 1.3 endpoints that we cannot reach. The supplier runs Prove inside its
// network: it sends a ClientHello whose random is our one-time challenge,
// completes the key exchange itself, records both byte streams and the
// handshake traffic secrets, and stops after the server's Finished. We run
// Check on the upload. Prove uses our own hello codec and key schedule, not
// crypto/tls, so nothing depends on how a TLS library fills its random.
package e4tls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"time"

	"github.com/paymanprime/rating_pqc/probe/hello"
)

// Record is what the container uploads.
type Record struct {
	Name      string   // endpoint name sent in SNI
	Challenge [32]byte // our challenge, which is the ClientHello random
	ToServer  []byte
	ToClient  []byte
	KeyLog    []byte // handshake traffic secrets only, in key-log format
}

// Offer is what the container asks for: browser-like by default.
var Offer = []hello.Group{hello.X25519MLKEM768, hello.X25519, hello.P256, hello.P384, hello.SecP256r1MLKEM768, hello.SecP384r1MLKEM1024}

const maxRecord = 1<<14 + 256

type tap struct {
	c        net.Conn
	toServer bytes.Buffer
	toClient bytes.Buffer
}

func (t *tap) write(b []byte) error { t.toServer.Write(b); _, err := t.c.Write(b); return err }

// record reads one TLS record and keeps its bytes.
func (t *tap) record() (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(t.c, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(h[3:]))
	if n > maxRecord {
		return 0, nil, fmt.Errorf("record of %d bytes", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(t.c, b); err != nil {
		return 0, nil, err
	}
	t.toClient.Write(h[:])
	t.toClient.Write(b)
	return h[0], append(h[:], b...), nil
}

// flight reads plaintext records, skipping change_cipher_spec, until the
// codec's parser has a complete first message or an alert.
func (t *tap) flight() (*hello.Flight, error) {
	var stream []byte
	for i := 0; i < 16; i++ {
		typ, rec, err := t.record()
		if err != nil {
			return nil, err
		}
		if typ == 20 {
			continue // middlebox-compatibility CCS (RFC 8446, D.4)
		}
		stream = append(stream, rec...)
		if f, err := hello.Read(bytes.NewReader(stream)); err == nil {
			return f, nil
		} else if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, err
		}
	}
	return nil, errors.New("no ServerHello")
}

func suiteHash(s uint16) (func() hash.Hash, int, error) {
	switch s {
	case 0x1301:
		return sha256.New, 16, nil
	case 0x1302:
		return sha512.New384, 32, nil
	}
	return nil, 0, fmt.Errorf("suite 0x%04X not offered", s)
}

func expandLabel(h func() hash.Hash, secret []byte, label string, ctx []byte, n int) []byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(n))
	l := "tls13 " + label
	info = append(info, byte(len(l)))
	info = append(info, l...)
	info = append(info, byte(len(ctx)))
	info = append(info, ctx...)
	out, err := hkdf.Expand(h, secret, string(info), n)
	if err != nil {
		panic(err)
	}
	return out
}

func cookieOf(msg []byte) []byte {
	if len(msg) < 4+2+32+1 {
		return nil
	}
	b := msg[4:]
	sid := int(b[34])
	off := 35 + sid + 2 + 1
	if len(b) < off+2 {
		return nil
	}
	ext := b[off+2:]
	for len(ext) >= 4 {
		t, n := binary.BigEndian.Uint16(ext), int(binary.BigEndian.Uint16(ext[2:]))
		if len(ext) < 4+n {
			return nil
		}
		if t == 44 && n >= 2 {
			return ext[6 : 4+n]
		}
		ext = ext[4+n:]
	}
	return nil
}

// Prove runs the evidence handshake against addr for name, answering challenge.
func Prove(addr, name string, challenge [32]byte, timeout time.Duration) (*Record, error) {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	return ProveConn(c, name, challenge)
}

// ProveConn runs the evidence handshake over an open connection.
func ProveConn(c net.Conn, name string, challenge [32]byte) (*Record, error) {
	return ProveConnExt(c, name, challenge, nil)
}

// ProveConnExt is ProveConn with extra ClientHello extensions. The Merkle
// Tree Certificate detector uses it to send trust_anchors and then reads the
// flight with record.Inspect; evidence never carries extra extensions.
func ProveConnExt(c net.Conn, name string, challenge [32]byte, extra []hello.Extension) (*Record, error) {
	t := &tap{c: c}
	keys := map[hello.Group]*hello.KeyPair{}
	for _, g := range Offer[:2] {
		kp, err := hello.NewKeyPair(g)
		if err != nil {
			return nil, err
		}
		keys[g] = kp
	}
	var sid [32]byte
	rand.Read(sid[:])
	spec := hello.Spec{ServerName: name, Versions: []uint16{hello.VersionTLS13}, Groups: Offer, Shares: Offer[:2],
		Random: &challenge, Keys: keys, SessionID: &sid, CipherSuites: []uint16{0x1301, 0x1302}, Extra: extra}
	ch1, err := hello.Build(spec)
	if err != nil {
		return nil, err
	}
	if err := t.write(ch1.Record); err != nil {
		return nil, err
	}
	f, err := t.flight()
	if err != nil {
		return nil, err
	}
	if f.Kind == hello.KindAlert {
		return nil, fmt.Errorf("server alert %d", f.AlertDesc)
	}
	if err := hello.Check(f, spec); err != nil {
		return nil, err
	}
	transcript := [][]byte{ch1.Message}
	if f.Kind == hello.KindHelloRetryRequest { // same random and session ID, one share for the asked group
		kp, err := hello.NewKeyPair(f.Group)
		if err != nil {
			return nil, err
		}
		keys[f.Group] = kp
		spec.Shares, spec.Cookie = []hello.Group{f.Group}, cookieOf(f.Message)
		ch2, err := hello.Build(spec)
		if err != nil {
			return nil, err
		}
		// Only an initial ClientHello may use record version 0x0301 (RFC 8446, 5.1).
		ch2.Record[1], ch2.Record[2] = 0x03, 0x03
		if err := t.write(ch2.Record); err != nil {
			return nil, err
		}
		hrr := f
		if f, err = t.flight(); err != nil {
			return nil, err
		}
		if f.Kind != hello.KindServerHello {
			return nil, fmt.Errorf("no ServerHello after the retry: kind %v, alert %d", f.Kind, f.AlertDesc)
		}
		if err := hello.Check(f, spec); err != nil {
			return nil, err
		}
		// The first ClientHello is replaced by its hash (RFC 8446, 4.4.1).
		newHash, _, err := suiteHash(f.Suite)
		if err != nil {
			return nil, err
		}
		h := newHash()
		h.Write(ch1.Message)
		d := h.Sum(nil)
		transcript = [][]byte{append([]byte{254, 0, 0, byte(len(d))}, d...), hrr.Message, ch2.Message}
	}
	transcript = append(transcript, f.Message)

	newHash, keyLen, err := suiteHash(f.Suite)
	if err != nil {
		return nil, err
	}
	shared, err := keys[f.Group].Shared(f.ServerShare)
	if err != nil {
		return nil, err
	}
	hashOf := func(parts ...[]byte) []byte {
		h := newHash()
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	hl := newHash().Size()
	early, _ := hkdf.Extract(newHash, make([]byte, hl), make([]byte, hl))
	derived := expandLabel(newHash, early, "derived", hashOf(), hl)
	hs, _ := hkdf.Extract(newHash, shared, derived)
	th := hashOf(transcript...)
	sHS := expandLabel(newHash, hs, "s hs traffic", th, hl)
	cHS := expandLabel(newHash, hs, "c hs traffic", th, hl)

	// Read the encrypted flight up to and including the server's Finished.
	block, _ := aes.NewCipher(expandLabel(newHash, sHS, "key", nil, keyLen))
	aead, _ := cipher.NewGCM(block)
	iv := expandLabel(newHash, sHS, "iv", nil, 12)
	var plain []byte
	for seq := uint64(0); seq < 64; {
		typ, rec, err := t.record()
		if err != nil {
			return nil, err
		}
		if typ == 20 {
			continue
		}
		if typ != 23 {
			return nil, fmt.Errorf("unexpected record type %d", typ)
		}
		nonce := append([]byte{}, iv...)
		for i := 0; i < 8; i++ {
			nonce[11-i] ^= byte(seq >> (8 * i))
		}
		pt, err := aead.Open(nil, nonce, rec[5:], rec[:5])
		if err != nil {
			return nil, fmt.Errorf("cannot decrypt server record %d: %w", seq, err)
		}
		seq++
		pt = bytes.TrimRight(pt, "\x00")
		if len(pt) == 0 || pt[len(pt)-1] != 22 {
			return nil, errors.New("unexpected inner content type")
		}
		plain = append(plain, pt[:len(pt)-1]...)
		for off := 0; off+4 <= len(plain); {
			n := int(plain[off+1])<<16 | int(plain[off+2])<<8 | int(plain[off+3])
			if off+4+n > len(plain) {
				break
			}
			if plain[off] == 20 { // Finished: stop; we never send our own
				r := &Record{Name: name, Challenge: challenge, ToServer: t.toServer.Bytes(), ToClient: t.toClient.Bytes()}
				cr := hex.EncodeToString(challenge[:])
				r.KeyLog = []byte(fmt.Sprintf("CLIENT_HANDSHAKE_TRAFFIC_SECRET %s %x\nSERVER_HANDSHAKE_TRAFFIC_SECRET %s %x\n", cr, cHS, cr, sHS))
				return r, nil
			}
			off += 4 + n
		}
	}
	return nil, errors.New("no Finished from the server")
}
