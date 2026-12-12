// Package record captures a TLS 1.3 handshake as bytes plus handshake
// secrets, and verifies such a record offline: it decrypts the server's
// handshake messages and checks CertificateVerify and Finished over a
// transcript that contains the ServerHello, and so the group the server chose
// (Stage 2 plan, "Recorded handshakes").
//
// A verified record proves that the holder of the leaf's key took part in a
// handshake in which that group was chosen. It does not prove when (the client
// chose its own random), where (it binds a key and a name, not an address),
// or that the chain validates (the classifier decides that).
package record

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net"
	"strings"
	"sync"
)

// Limit bounds what a Tee keeps in each direction: far more than a handshake.
const Limit = 64 << 10

// Tee wraps a connection and keeps every byte in each direction, up to Limit.
type Tee struct {
	net.Conn
	mu       sync.Mutex
	toServer bytes.Buffer
	toClient bytes.Buffer
}

func (t *Tee) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	t.mu.Lock()
	if t.toClient.Len()+n <= Limit {
		t.toClient.Write(p[:n])
	}
	t.mu.Unlock()
	return n, err
}

func (t *Tee) Write(p []byte) (int, error) {
	t.mu.Lock()
	if t.toServer.Len()+len(p) <= Limit {
		t.toServer.Write(p)
	}
	t.mu.Unlock()
	return t.Conn.Write(p)
}

// Bytes returns copies of what was sent and received.
func (t *Tee) Bytes() (toServer, toClient []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return bytes.Clone(t.toServer.Bytes()), bytes.Clone(t.toClient.Bytes())
}

// Labels the key log keeps. Everything else, the application traffic and
// exporter secrets above all, is dropped before it is stored.
var keptLabels = []string{"CLIENT_HANDSHAKE_TRAFFIC_SECRET ", "SERVER_HANDSHAKE_TRAFFIC_SECRET "}

// KeyLog is a tls.Config.KeyLogWriter that keeps only the handshake secrets.
type KeyLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (k *KeyLog) Write(p []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, line := range strings.SplitAfter(string(p), "\n") {
		for _, l := range keptLabels {
			if strings.HasPrefix(line, l) {
				k.buf.WriteString(line)
			}
		}
	}
	return len(p), nil
}

// String returns the kept lines.
func (k *KeyLog) String() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.buf.String()
}

// UnexpectedKeyLogLines returns the labels of key-log lines other than the
// two handshake secrets: the checker job alarms on any.
func UnexpectedKeyLogLines(keylog string) []string {
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(keylog), "\n") {
		if line == "" {
			continue
		}
		ok := false
		for _, l := range keptLabels {
			ok = ok || strings.HasPrefix(line, l)
		}
		if !ok {
			f := strings.Fields(line)
			if len(f) > 0 {
				out = append(out, f[0])
			}
		}
	}
	return out
}

// Result is what a verified record proves.
type Result struct {
	Group     uint16              // key_share group in the ServerHello the signature covers
	Suite     uint16              // cipher suite
	Retried   bool                // a HelloRetryRequest came first
	Leaf      *x509.Certificate   // the certificate whose key signed the transcript
	Chain     []*x509.Certificate // as sent
	SigScheme uint16
}

// ErrUnsupported marks a record this checker cannot check (a signature
// scheme or suite it does not implement): reported, never a failure.
var ErrUnsupported = errors.New("record: not supported by this checker")

type rec struct {
	typ  byte
	hdr  []byte
	body []byte
}

func records(b []byte) ([]rec, error) {
	var out []rec
	for len(b) > 0 {
		if len(b) < 5 {
			return nil, errors.New("record: truncated header")
		}
		n := int(binary.BigEndian.Uint16(b[3:5]))
		if len(b) < 5+n || n > 1<<14+256 {
			return nil, errors.New("record: truncated or oversized record")
		}
		out = append(out, rec{b[0], b[:5], b[5 : 5+n]})
		b = b[5+n:]
	}
	return out, nil
}

// split cuts concatenated handshake bytes into messages.
func split(b []byte) ([][]byte, error) {
	var out [][]byte
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("record: truncated handshake header")
		}
		n := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
		if len(b) < 4+n {
			return nil, errors.New("record: truncated handshake message")
		}
		out = append(out, b[:4+n])
		b = b[4+n:]
	}
	return out, nil
}

func expandLabel(h func() hash.Hash, secret []byte, label string, ctx []byte, n int) ([]byte, error) {
	var info []byte
	info = binary.BigEndian.AppendUint16(info, uint16(n))
	l := "tls13 " + label
	info = append(info, byte(len(l)))
	info = append(info, l...)
	info = append(info, byte(len(ctx)))
	info = append(info, ctx...)
	return hkdf.Expand(h, secret, string(info), n)
}

// hrrRandom is SHA-256("HelloRetryRequest").
var hrrRandom = []byte{0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C}

// cur is a bounds-checked reader.
type cur struct {
	b   []byte
	bad bool
}

func (c *cur) take(n int) []byte {
	if c.bad || n < 0 || n > len(c.b) {
		c.bad = true
		return nil
	}
	p := c.b[:n]
	c.b = c.b[n:]
	return p
}
func (c *cur) u8() int {
	p := c.take(1)
	if p == nil {
		return 0
	}
	return int(p[0])
}
func (c *cur) u16() int {
	p := c.take(2)
	if p == nil {
		return 0
	}
	return int(binary.BigEndian.Uint16(p))
}
func (c *cur) u24() int {
	p := c.take(3)
	if p == nil {
		return 0
	}
	return int(p[0])<<16 | int(p[1])<<8 | int(p[2])
}

// Verify checks a record. toServer and toClient are the captured byte
// streams; keylog holds the handshake secrets in the standard key-log format.
// A record may come from anyone, so a malformed one yields an error, never a
// panic.
func Verify(toServer, toClient []byte, keylog string) (res *Result, err error) {
	defer func() {
		if r := recover(); r != nil { // a backstop: every read below is bounds-checked
			res, err = nil, fmt.Errorf("record: malformed: %v", r)
		}
	}()
	return verify(toServer, toClient, keylog)
}

// opened is a server flight decrypted up to its Finished, before any check.
type opened struct {
	res        *Result
	transcript [][]byte // the hellos, as hashed
	msgs       [][]byte // the encrypted handshake messages, Finished last
	newHash    func() hash.Hash
	secret     []byte // the server handshake traffic secret
}

func (o *opened) hashOf(msgs ...[]byte) []byte {
	h := o.newHash()
	for _, m := range msgs {
		h.Write(m)
	}
	return h.Sum(nil)
}

// open reads the hellos and decrypts the server's flight to its Finished.
func open(toServer, toClient []byte, keylog string) (*opened, error) {
	// Client side: one or two ClientHellos in plaintext records.
	cr, err := records(toServer)
	if err != nil {
		return nil, err
	}
	var chBytes []byte
	for _, r := range cr {
		if r.typ == 23 { // the client's encrypted Finished starts here
			break
		}
		if r.typ == 22 {
			chBytes = append(chBytes, r.body...)
		}
	}
	chs, err := split(chBytes)
	if err != nil || len(chs) == 0 || chs[0][0] != 1 || len(chs[0]) < 38 {
		return nil, errors.New("record: no ClientHello")
	}
	clientRandom := chs[0][6:38]

	// Server side: plaintext ServerHello (perhaps after a HelloRetryRequest), then encrypted records.
	sr, err := records(toClient)
	if err != nil {
		return nil, err
	}
	var plain []byte
	var enc []rec
	for _, r := range sr {
		switch r.typ {
		case 22:
			plain = append(plain, r.body...)
		case 23:
			enc = append(enc, r)
		case 21:
			return nil, errors.New("record: the server sent an alert")
		}
	}
	sms, err := split(plain)
	if err != nil || len(sms) == 0 || len(sms) > 2 {
		return nil, errors.New("record: no ServerHello")
	}
	for _, m := range sms {
		if m[0] != 2 || len(m) < 38 {
			return nil, errors.New("record: plaintext message is not a ServerHello")
		}
	}
	res := &Result{}
	sh := sms[len(sms)-1]
	if bytes.Equal(sh[6:38], hrrRandom) {
		return nil, errors.New("record: ends at a HelloRetryRequest")
	}
	if len(sms) == 2 {
		if !bytes.Equal(sms[0][6:38], hrrRandom) {
			return nil, errors.New("record: two ServerHellos")
		}
		if len(chs) < 2 {
			return nil, errors.New("record: retry without a second ClientHello")
		}
		res.Retried = true
	}
	// The ServerHello: suite, then the key_share and supported_versions extensions.
	c := &cur{b: sh[4:]}
	c.take(2 + 32)
	c.take(c.u8())
	res.Suite = uint16(c.u16())
	c.u8()
	exts := &cur{b: c.take(c.u16())}
	tls13 := false
	for len(exts.b) > 0 && !exts.bad {
		t := exts.u16()
		data := &cur{b: exts.take(exts.u16())}
		switch t {
		case 51:
			res.Group = uint16(data.u16())
		case 43:
			tls13 = data.u16() == 0x0304
		}
	}
	if c.bad || exts.bad || !tls13 || res.Group == 0 {
		return nil, errors.New("record: malformed TLS 1.3 ServerHello")
	}
	var newHash func() hash.Hash
	var keyLen int
	switch res.Suite {
	case 0x1301:
		newHash, keyLen = sha256.New, 16
	case 0x1302:
		newHash, keyLen = sha512.New384, 32
	case 0x1303:
		newHash, keyLen = sha256.New, 32
	default:
		return nil, fmt.Errorf("%w: cipher suite 0x%04X", ErrUnsupported, res.Suite)
	}
	hashOf := func(msgs ...[]byte) []byte {
		h := newHash()
		for _, m := range msgs {
			h.Write(m)
		}
		return h.Sum(nil)
	}
	var transcript [][]byte
	if res.Retried { // RFC 9846, 4.4.1: the first ClientHello is replaced by message_hash
		d := hashOf(chs[0])
		mh := append([]byte{254, 0, 0, byte(len(d))}, d...)
		transcript = [][]byte{mh, sms[0], chs[1], sh}
	} else {
		transcript = [][]byte{chs[0], sh}
	}

	// The server handshake traffic secret for this client random.
	var secret []byte
	sc := bufio.NewScanner(strings.NewReader(keylog))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 3 && f[0] == "SERVER_HANDSHAKE_TRAFFIC_SECRET" && f[1] == hex.EncodeToString(clientRandom) {
			secret, _ = hex.DecodeString(f[2])
		}
	}
	if len(secret) != newHash().Size() {
		return nil, errors.New("record: no server handshake secret for this ClientHello")
	}
	key, err := expandLabel(newHash, secret, "key", nil, keyLen)
	if err != nil {
		return nil, err
	}
	iv, err := expandLabel(newHash, secret, "iv", nil, 12)
	if err != nil {
		return nil, err
	}
	var aead interface {
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
	}
	if res.Suite == 0x1303 {
		aead = chachaPoly{key: key}
	} else {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		if aead, err = cipher.NewGCM(block); err != nil {
			return nil, err
		}
	}

	// Decrypt until Finished.
	var hs []byte
	var msgs [][]byte
	done := false
	for seq, r := range enc {
		nonce := append([]byte{}, iv...)
		for i := 0; i < 8; i++ {
			nonce[len(nonce)-1-i] ^= byte(uint64(seq) >> (8 * i))
		}
		pt, err := aead.Open(nil, nonce, r.body, r.hdr)
		if err != nil {
			return nil, fmt.Errorf("record: decryption of server record %d failed", seq)
		}
		pt = bytes.TrimRight(pt, "\x00")
		if len(pt) == 0 || pt[len(pt)-1] != 22 {
			return nil, errors.New("record: unexpected inner content type")
		}
		hs = append(hs, pt[:len(pt)-1]...)
		if m, err := split(hs); err == nil && len(m) > 0 && m[len(m)-1][0] == 20 {
			msgs, done = m, true
			break
		}
	}
	if !done {
		return nil, errors.New("record: incomplete server flight")
	}
	return &opened{res: res, transcript: transcript, msgs: msgs, newHash: newHash, secret: secret}, nil
}

func verify(toServer, toClient []byte, keylog string) (*Result, error) {
	o, err := open(toServer, toClient, keylog)
	if err != nil {
		return nil, err
	}
	if len(o.msgs) < 4 {
		return nil, errors.New("record: incomplete server flight")
	}
	res, transcript, msgs, newHash, secret, hashOf := o.res, o.transcript, o.msgs, o.newHash, o.secret, o.hashOf
	var certMsg, cvMsg, finMsg []byte
	for _, m := range msgs {
		switch m[0] {
		case 11:
			certMsg = m
		case 15:
			cvMsg = m
		case 20:
			finMsg = m
		}
	}
	if certMsg == nil || cvMsg == nil || finMsg == nil {
		return nil, errors.New("record: missing Certificate, CertificateVerify or Finished")
	}
	// Certificate: context, then a list of (cert_data, extensions).
	cc := &cur{b: certMsg[4:]}
	cc.take(cc.u8())
	list := &cur{b: cc.take(cc.u24())}
	for len(list.b) > 0 && !list.bad {
		der := list.take(list.u24())
		list.take(list.u16())
		if list.bad {
			break
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("record: certificate: %w", err)
		}
		res.Chain = append(res.Chain, cert)
	}
	if cc.bad || list.bad || len(res.Chain) == 0 {
		return nil, errors.New("record: malformed or empty certificate list")
	}
	res.Leaf = res.Chain[0]

	// CertificateVerify covers the transcript up to and including Certificate.
	var upToCert, upToCV [][]byte
	for _, m := range msgs {
		upToCert = append(upToCert, m)
		if m[0] == 11 {
			break
		}
	}
	for _, m := range msgs {
		upToCV = append(upToCV, m)
		if m[0] == 15 {
			break
		}
	}
	th := hashOf(append(append([][]byte{}, transcript...), upToCert...)...)
	content := append(bytes.Repeat([]byte{0x20}, 64), []byte("TLS 1.3, server CertificateVerify\x00")...)
	content = append(content, th...)
	cv := &cur{b: cvMsg[4:]}
	res.SigScheme = uint16(cv.u16())
	sig := cv.take(cv.u16())
	if cv.bad {
		return nil, errors.New("record: malformed CertificateVerify")
	}
	if err := verifySig(res.Leaf.PublicKey, res.SigScheme, content, sig); err != nil {
		if errors.Is(err, ErrUnsupported) {
			return res, err // what was decrypted stands; the signature could not be checked
		}
		return nil, fmt.Errorf("record: CertificateVerify: %w", err)
	}
	// Finished covers the transcript up to and including CertificateVerify.
	fk, err := expandLabel(newHash, secret, "finished", nil, newHash().Size())
	if err != nil {
		return nil, err
	}
	mac := hmac.New(newHash, fk)
	mac.Write(hashOf(append(append([][]byte{}, transcript...), upToCV...)...))
	if !hmac.Equal(mac.Sum(nil), finMsg[4:]) {
		return nil, errors.New("record: server Finished does not match")
	}
	return res, nil
}

// Inspect decrypts the server's flight and returns its EncryptedExtensions
// message and the certificates as sent, without checking any signature or
// parsing any certificate (Stage 5 plan, "Merkle Tree Certificates"). It is
// for detection only, such as reading which trust anchors a server lists;
// nothing it returns is evidence.
func Inspect(toServer, toClient []byte, keylog string) (ee []byte, certs [][]byte, err error) {
	defer func() {
		if p := recover(); p != nil { // a backstop: every read below is bounds-checked
			ee, certs, err = nil, nil, fmt.Errorf("record: malformed: %v", p)
		}
	}()
	o, err := open(toServer, toClient, keylog)
	if err != nil {
		return nil, nil, err
	}
	for _, m := range o.msgs {
		switch m[0] {
		case 8:
			ee = m
		case 11:
			cc := &cur{b: m[4:]}
			cc.take(cc.u8())
			list := &cur{b: cc.take(cc.u24())}
			for len(list.b) > 0 && !list.bad {
				der := list.take(list.u24())
				list.take(list.u16())
				if !list.bad {
					certs = append(certs, append([]byte(nil), der...))
				}
			}
			if cc.bad || list.bad {
				return nil, nil, errors.New("record: malformed certificate list")
			}
		}
	}
	if ee == nil {
		return nil, nil, errors.New("record: no EncryptedExtensions")
	}
	return ee, certs, nil
}
