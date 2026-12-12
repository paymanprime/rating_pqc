package sshprobe

import (
	"bufio"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net"
	"time"
)

// Record is the evidence container's upload for one SSH endpoint. The 16-byte
// cookie of our KEXINIT is the challenge. The server's host key signs the
// exchange hash, which covers both KEXINIT messages whole: so the signature
// proves the server's complete algorithm offer, not only the method used for
// this one exchange (RFC 4253, 7.1 and 8; RFC 5656, 4; RFC 8731, 3).
type Record struct {
	Endpoint  string
	Challenge [16]byte
	VC, VS    string // version strings, without CR LF
	IC, IS    []byte // KEXINIT payloads, client's then server's
	Kex       string // the elliptic-curve method the container used
	KS        []byte // host key blob
	QC, QS    []byte // ephemeral public values
	Ephemeral []byte // the container's ephemeral private key, revealed: the session is discarded
	Sig       []byte // signature blob from KEX_ECDH_REPLY
}

// EvidenceVersion is the evidence container's version string: a supplier's
// logs show the container, not our probes.
const EvidenceVersion = "SSH-2.0-pqr_evidence_1.0"

var kexCurves = map[string]struct {
	curve func() ecdh.Curve
	hash  func() hash.Hash
}{
	"curve25519-sha256":            {ecdh.X25519, sha256.New},
	"curve25519-sha256@libssh.org": {ecdh.X25519, sha256.New},
	"ecdh-sha2-nistp256":           {ecdh.P256, sha256.New},
	"ecdh-sha2-nistp384":           {ecdh.P384, sha512.New384},
	"ecdh-sha2-nistp521":           {ecdh.P521, sha512.New},
}

// Prove runs the evidence exchange against addr, answering challenge.
func Prove(addr string, challenge [16]byte, timeout time.Duration) (*Record, error) {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	br := bufio.NewReaderSize(c, 4096)
	r := &Record{Endpoint: addr, Challenge: challenge, VC: EvidenceVersion}
	if _, err := io.WriteString(c, EvidenceVersion+"\r\n"); err != nil {
		return nil, err
	}
	for i := 0; ; i++ {
		line, err := readLine(br)
		if err != nil {
			return nil, err
		}
		if len(line) >= 8 && line[:8] == "SSH-2.0-" {
			r.VS = line
			break
		}
		if i > maxPre {
			return nil, perr("no version string")
		}
	}
	if r.IS, err = readPacket(br); err != nil {
		return nil, err
	}
	offer, err := ParseKexInit(r.IS)
	if err != nil {
		return nil, err
	}
	r.Kex, _ = pickKex(offer.Kex)
	hk := first(hostKeyOrder, offer.HostKey)
	if r.Kex == "" || hk == "" {
		return nil, perr("no key exchange or host-key algorithm the container can run")
	}
	r.IC = clientKexInit(r.Kex, hk, offer)
	copy(r.IC[1:17], challenge[:]) // the cookie carries the challenge
	priv, err := kexCurves[r.Kex].curve().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	r.QC, r.Ephemeral = priv.PublicKey().Bytes(), priv.Bytes()
	if err := writePacket(c, r.IC); err != nil {
		return nil, err
	}
	if err := writePacket(c, append([]byte{msgEcdhIn}, sshString(r.QC)...)); err != nil {
		return nil, err
	}
	for i := 0; i < 4; i++ {
		p, err := readPacket(br)
		if err != nil {
			return nil, err
		}
		if p[0] == 2 || p[0] == 4 { // ignore, debug
			continue
		}
		if p[0] != msgEcdhRe {
			return nil, perr("expected KEX_ECDH_REPLY, got %d", p[0])
		}
		rr := &rd{b: p[1:]}
		r.KS, r.QS, r.Sig = rr.str(), rr.str(), rr.str()
		if rr.bad {
			return nil, perr("malformed KEX_ECDH_REPLY")
		}
		disconnect(c)
		return r, nil
	}
	return nil, perr("no KEX_ECDH_REPLY")
}

// Evidence is what a passing SSH record proves.
type Evidence struct {
	Endpoint string
	Offer    []string // the server's key-exchange methods, as signed by its host key
	HostKey  *HostKey
	Strict   bool
}

func mpint(b []byte) []byte {
	n := new(big.Int).SetBytes(b).Bytes() // minimal, unsigned
	if len(n) > 0 && n[0]&0x80 != 0 {
		n = append([]byte{0}, n...)
	}
	return sshString(n)
}

// exchangeHash is H = HASH(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K).
func exchangeHash(r *Record, k []byte) ([]byte, error) {
	kc, ok := kexCurves[r.Kex]
	if !ok {
		return nil, fmt.Errorf("unsupported method %q", r.Kex)
	}
	h := kc.hash()
	for _, s := range [][]byte{[]byte(r.VC), []byte(r.VS), r.IC, r.IS, r.KS, r.QC, r.QS} {
		h.Write(sshString(s))
	}
	h.Write(mpint(k))
	return h.Sum(nil), nil
}

func verifySig(ks, sigBlob, H []byte) (*HostKey, error) {
	key, err := ParseHostKey(ks)
	if err != nil {
		return nil, err
	}
	sr := &rd{b: sigBlob}
	alg, sig := string(sr.str()), sr.str()
	if sr.bad {
		return nil, perr("malformed signature")
	}
	kr := &rd{b: ks}
	kr.str()
	switch key.Type {
	case "ssh-ed25519":
		pub := kr.str()
		if alg != "ssh-ed25519" || !ed25519.Verify(ed25519.PublicKey(pub), H, sig) {
			return nil, errors.New("host-key signature does not verify")
		}
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		kr.str()
		q := kr.str()
		curves := map[string]struct {
			c elliptic.Curve
			h crypto.Hash
		}{"nistp256": {elliptic.P256(), crypto.SHA256}, "nistp384": {elliptic.P384(), crypto.SHA384}, "nistp521": {elliptic.P521(), crypto.SHA512}}
		cv := curves[key.Curve]
		if cv.c == nil || alg != key.Type {
			return nil, errors.New("bad ECDSA host key")
		}
		pk := ecdsaKey(cv.c, q)
		if pk == nil {
			return nil, errors.New("bad ECDSA host key")
		}
		inner := &rd{b: sig}
		rb, sb := inner.str(), inner.str()
		d := cv.h.New()
		d.Write(H)
		if inner.bad || !ecdsa.Verify(pk, d.Sum(nil), new(big.Int).SetBytes(rb), new(big.Int).SetBytes(sb)) {
			return nil, errors.New("host-key signature does not verify")
		}
	case "ssh-rsa":
		e, n := kr.str(), kr.str()
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		var hh crypto.Hash
		switch alg {
		case "rsa-sha2-256":
			hh = crypto.SHA256
		case "rsa-sha2-512":
			hh = crypto.SHA512
		default:
			return nil, fmt.Errorf("RSA signature algorithm %q not accepted", alg)
		}
		d := hh.New()
		d.Write(H)
		if err := rsa.VerifyPKCS1v15(pub, hh, d.Sum(nil), sig); err != nil {
			return nil, errors.New("host-key signature does not verify")
		}
		key.Alg = alg
	default:
		return nil, fmt.Errorf("host-key type %q not supported by this checker", key.Type)
	}
	if key.Alg == "" {
		key.Alg = alg
	}
	return key, nil
}

// Check verifies an SSH record. consume must atomically spend the challenge
// for the record's endpoint. A record can come from anyone, so a malformed one
// yields an error, never a panic.
func Check(r *Record, consume func(challenge [16]byte, endpoint string) error) (ev *Evidence, err error) {
	defer func() {
		if p := recover(); p != nil {
			ev, err = nil, fmt.Errorf("malformed record: %v", p)
		}
	}()
	if _, ok := kexCurves[r.Kex]; !ok {
		return nil, fmt.Errorf("unsupported method %q", r.Kex)
	}
	return check(r, consume)
}

func check(r *Record, consume func(challenge [16]byte, endpoint string) error) (*Evidence, error) {
	if len(r.IC) < 17 || r.IC[0] != msgKexInit || subtle.ConstantTimeCompare(r.IC[1:17], r.Challenge[:]) != 1 {
		return nil, errors.New("client KEXINIT does not carry the challenge")
	}
	if err := consume(r.Challenge, r.Endpoint); err != nil {
		return nil, err
	}
	cl, err := ParseKexInit(r.IC)
	if err != nil {
		return nil, err
	}
	if len(cl.Kex) != 1 || cl.Kex[0] != r.Kex {
		return nil, errors.New("client offered other methods than the one recorded")
	}
	sv, err := ParseKexInit(r.IS)
	if err != nil {
		return nil, err
	}
	// Recompute K from the revealed ephemeral key, so K is bound to Q_C and Q_S.
	curve := kexCurves[r.Kex].curve()
	priv, err := curve.NewPrivateKey(r.Ephemeral)
	if err != nil || subtle.ConstantTimeCompare(priv.PublicKey().Bytes(), r.QC) != 1 {
		return nil, errors.New("ephemeral key does not match Q_C")
	}
	qs, err := curve.NewPublicKey(r.QS)
	if err != nil {
		return nil, err
	}
	k, err := priv.ECDH(qs)
	if err != nil {
		return nil, err
	}
	H, err := exchangeHash(r, k)
	if err != nil {
		return nil, err
	}
	key, err := verifySig(r.KS, r.Sig, H)
	if err != nil {
		return nil, err
	}
	return &Evidence{Endpoint: r.Endpoint, Offer: sv.Kex, HostKey: key, Strict: sv.Strict}, nil
}
