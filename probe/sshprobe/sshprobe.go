// Package sshprobe reads what an SSH server offers without logging in. It
// exchanges version strings, reads the server's KEXINIT, and then, to see the
// host key a current client would be given, runs one elliptic-curve key
// exchange up to the server's reply. It never sends NEWKEYS, never
// authenticates, and disconnects politely.
package sshprobe

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"time"
)

// ClientVersion names us and points to the probing notice. The prober sets
// it from the scanner's domain at start-up (VersionFor).
var ClientVersion = VersionFor("pqr.example")

// VersionFor is our version string for a scanner domain. RFC 4253 allows
// printable ASCII without spaces in the software version and a comment after
// one space; the whole line stays under 255 bytes.
func VersionFor(scannerDomain string) string {
	return "SSH-2.0-pqr_probe_1.0 +https://" + scannerDomain + "/probing.txt"
}

// OpenSSH 10 client defaults (ssh_config(5)), so the probe sees what a
// current client gets. The KEX list is the profile's mainstream-client order.
var hostKeyOrder = []string{
	"ssh-mldsa44-ed25519", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
	"rsa-sha2-512", "rsa-sha2-256",
}

// KexInit is the server's offer.
type KexInit struct {
	Kex, HostKey, CiphersCS, CiphersSC, MACsCS, MACsSC, CompCS, CompSC []string
	Strict, ExtInfo                                                    bool
}

// HostKey is the key the server presented in its key-exchange reply.
type HostKey struct {
	Type  string // e.g. ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256
	Alg   string // signature algorithm negotiated, e.g. rsa-sha2-512
	Bits  int    // RSA modulus size
	Curve string // ECDSA curve
}

// Result is one probe's observation.
type Result struct {
	ServerVersion string
	PreBanner     int // lines the server sent before its version string
	Offer         KexInit
	Kex           string // method our probe used to obtain the host key
	Key           *HostKey
}

const (
	maxLine    = 255   // RFC 4253, Section 4.2, including CR LF
	maxPre     = 32    // lines before the version string we tolerate
	maxPacket  = 35000 // RFC 4253, Section 6.1
	msgDiscon  = 1
	msgKexInit = 20
	msgEcdhIn  = 30
	msgEcdhRe  = 31
)

var ErrProtocol = errors.New("ssh protocol error")

func perr(f string, a ...any) error { return fmt.Errorf("%w: "+f, append([]any{ErrProtocol}, a...)...) }

// Probe connects to addr and returns what the server offers.
func Probe(addr string, timeout time.Duration) (*Result, error) {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	return Exchange(c)
}

// Exchange runs the probe over an established connection.
func Exchange(c io.ReadWriter) (*Result, error) {
	return ExchangeAs(c, ClientVersion)
}

// ExchangeAs runs the probe with the given version string.
func ExchangeAs(c io.ReadWriter, version string) (*Result, error) {
	br := bufio.NewReaderSize(c, 4096)
	res := &Result{}
	if _, err := io.WriteString(c, version+"\r\n"); err != nil {
		return nil, err
	}
	for {
		line, err := readLine(br)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(line, "SSH-") {
			if !strings.HasPrefix(line, "SSH-2.0-") && !strings.HasPrefix(line, "SSH-1.99-") {
				return nil, perr("unsupported version %q", line)
			}
			res.ServerVersion = line
			break
		}
		if res.PreBanner++; res.PreBanner > maxPre {
			return nil, perr("too many lines before the version string")
		}
	}
	p, err := readPacket(br)
	if err != nil {
		return nil, err
	}
	sk, err := ParseKexInit(p)
	if err != nil {
		return nil, err
	}
	res.Offer = *sk

	// Choose an elliptic-curve method we can run, and the host-key algorithm a
	// current client would get, then send our KEXINIT and an ECDH init.
	kex, curve := pickKex(sk.Kex)
	hk := first(hostKeyOrder, sk.HostKey)
	if kex == "" || hk == "" {
		disconnect(c)
		return res, nil // offer recorded; host key not obtainable with our methods
	}
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := writePacket(c, clientKexInit(kex, hk, sk)); err != nil {
		return nil, err
	}
	if err := writePacket(c, append([]byte{msgEcdhIn}, sshString(priv.PublicKey().Bytes())...)); err != nil {
		return nil, err
	}
	for i := 0; i < 4; i++ { // skip ignore/debug messages
		p, err := readPacket(br)
		if err != nil {
			return nil, err
		}
		if p[0] != msgEcdhRe {
			if p[0] == 2 || p[0] == 4 {
				continue
			}
			return nil, perr("expected KEX_ECDH_REPLY, got message %d", p[0])
		}
		r := &rd{b: p[1:]}
		blob := r.str()
		if r.bad {
			return nil, perr("malformed KEX_ECDH_REPLY")
		}
		key, err := ParseHostKey(blob)
		if err != nil {
			return nil, err
		}
		key.Alg = hk
		res.Kex, res.Key = kex, key
		disconnect(c)
		return res, nil
	}
	return nil, perr("no KEX_ECDH_REPLY")
}

func readLine(br *bufio.Reader) (string, error) {
	var b []byte
	for {
		ch, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if ch == '\n' {
			return strings.TrimSuffix(string(b), "\r"), nil
		}
		if b = append(b, ch); len(b) > maxLine {
			return "", perr("line longer than %d bytes", maxLine)
		}
	}
}

func readPacket(r io.Reader) ([]byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:4])
	pad := int(h[4])
	if n < 5 || n > maxPacket || pad < 4 || int(n)-1 <= pad {
		return nil, perr("bad packet length %d or padding %d", n, pad)
	}
	b := make([]byte, n-1)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b[:int(n)-1-pad], nil
}

func writePacket(w io.Writer, payload []byte) error {
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	b := make([]byte, 5+len(payload)+pad)
	binary.BigEndian.PutUint32(b, uint32(1+len(payload)+pad))
	b[4] = byte(pad)
	copy(b[5:], payload)
	rand.Read(b[5+len(payload):])
	_, err := w.Write(b)
	return err
}

func disconnect(w io.Writer) {
	p := []byte{msgDiscon, 0, 0, 0, 11} // SSH_DISCONNECT_BY_APPLICATION
	p = append(p, sshString([]byte("probe complete"))...)
	p = append(p, sshString(nil)...)
	writePacket(w, p)
}

type rd struct {
	b   []byte
	bad bool
}

func (r *rd) take(n int) []byte {
	if r.bad || n < 0 || len(r.b) < n {
		r.bad = true
		return nil
	}
	p := r.b[:n]
	r.b = r.b[n:]
	return p
}
func (r *rd) u32() uint32 {
	p := r.take(4)
	if p == nil {
		return 0
	}
	return binary.BigEndian.Uint32(p)
}
func (r *rd) str() []byte {
	n := r.u32()
	if n > maxPacket {
		r.bad = true
		return nil
	}
	return r.take(int(n))
}
func (r *rd) list() []string {
	s := r.str()
	if r.bad || len(s) == 0 {
		return nil
	}
	out := strings.Split(string(s), ",")
	for _, x := range out {
		if x == "" || len(x) > 64 {
			r.bad = true
		}
	}
	return out
}

// ParseKexInit parses an SSH_MSG_KEXINIT payload (RFC 4253, Section 7.1).
func ParseKexInit(p []byte) (*KexInit, error) {
	if len(p) < 17 || p[0] != msgKexInit {
		return nil, perr("not a KEXINIT")
	}
	r := &rd{b: p[17:]}
	k := &KexInit{Kex: r.list(), HostKey: r.list(), CiphersCS: r.list(), CiphersSC: r.list(),
		MACsCS: r.list(), MACsSC: r.list(), CompCS: r.list(), CompSC: r.list()}
	r.list()
	r.list() // languages
	r.take(1)
	r.u32()
	if r.bad || len(k.Kex) == 0 || len(k.HostKey) == 0 {
		return nil, perr("malformed KEXINIT")
	}
	// Markers that are not methods: strict key exchange (the Terrapin fix) and extension negotiation.
	var kex []string
	for _, a := range k.Kex {
		switch {
		case strings.HasPrefix(a, "kex-strict-s-"):
			k.Strict = true
		case a == "ext-info-s":
			k.ExtInfo = true
		default:
			kex = append(kex, a)
		}
	}
	k.Kex = kex
	return k, nil
}

// ParseHostKey reads the type and size of a public host-key blob.
func ParseHostKey(blob []byte) (*HostKey, error) {
	r := &rd{b: blob}
	t := string(r.str())
	k := &HostKey{Type: t}
	switch {
	case t == "ssh-rsa":
		r.str() // e
		n := r.str()
		if r.bad {
			return nil, perr("malformed RSA key")
		}
		k.Bits = new(big.Int).SetBytes(n).BitLen()
	case strings.HasPrefix(t, "ecdsa-sha2-"):
		k.Curve = string(r.str())
		r.str()
	case t == "ssh-ed25519":
		if len(r.str()) != 32 {
			r.bad = true
		}
	}
	if r.bad || t == "" {
		return nil, perr("malformed host key")
	}
	return k, nil
}

func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

func first(pref, offered []string) string {
	m := map[string]bool{}
	for _, o := range offered {
		m[o] = true
	}
	for _, p := range pref {
		if m[p] {
			return p
		}
	}
	return ""
}

func pickKex(offered []string) (string, ecdh.Curve) {
	for _, c := range []struct {
		name  string
		curve ecdh.Curve
	}{{"curve25519-sha256", ecdh.X25519()}, {"curve25519-sha256@libssh.org", ecdh.X25519()},
		{"ecdh-sha2-nistp256", ecdh.P256()}, {"ecdh-sha2-nistp384", ecdh.P384()}, {"ecdh-sha2-nistp521", ecdh.P521()}} {
		for _, o := range offered {
			if o == c.name {
				return c.name, c.curve
			}
		}
	}
	return "", nil
}

func clientKexInit(kex, hostKey string, s *KexInit) []byte {
	p := []byte{msgKexInit}
	cookie := make([]byte, 16)
	rand.Read(cookie)
	p = append(p, cookie...)
	pick := func(l []string, pref ...string) string {
		if x := first(pref, l); x != "" {
			return x
		}
		if len(l) > 0 {
			return l[0]
		}
		return "none"
	}
	for _, l := range []string{
		kex, hostKey,
		pick(s.CiphersCS, "aes128-ctr", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"),
		pick(s.CiphersSC, "aes128-ctr", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"),
		pick(s.MACsCS, "hmac-sha2-256", "hmac-sha2-256-etm@openssh.com"),
		pick(s.MACsSC, "hmac-sha2-256", "hmac-sha2-256-etm@openssh.com"),
		"none", "none", "", "",
	} {
		p = append(p, sshString([]byte(l))...)
	}
	return append(p, 0, 0, 0, 0, 0)
}

// markers are KEXINIT names that announce extensions (RFC 8308's ext-info,
// OpenSSH's strict key exchange), not key-exchange methods.
var markers = map[string]bool{"kex-strict-s-v00@openssh.com": true, "ext-info-s": true, "ext-info-c": true, "kex-strict-c-v00@openssh.com": true}

// Methods is a KEXINIT key-exchange list without its extension markers: the
// methods a server offers, in its order of preference.
func Methods(kex []string) []string {
	var out []string
	for _, k := range kex {
		if !markers[k] {
			out = append(out, k)
		}
	}
	return out
}
