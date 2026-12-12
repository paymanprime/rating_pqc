package e4tls

import (
	"bytes"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/record"
)

// Challenge is what we issued: one use, bound to a supplier and an endpoint name.
type Challenge struct {
	Value    [32]byte
	Supplier string
	Endpoint string
	Expires  time.Time
}

// Store consumes challenges atomically. Production uses the database function
// in challenge.sql; Memory is for tests.
type Store interface {
	Consume(v [32]byte, now time.Time) (*Challenge, error)
}

var ErrChallenge = errors.New("challenge unknown, used or expired")

type Memory struct {
	mu   sync.Mutex
	open map[[32]byte]Challenge
}

func (m *Memory) Issue(c Challenge) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.open == nil {
		m.open = map[[32]byte]Challenge{}
	}
	m.open[c.Value] = c
}

func (m *Memory) Consume(v [32]byte, now time.Time) (*Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.open[v]
	delete(m.open, v) // used, whatever happens next
	if !ok || !now.Before(c.Expires) {
		return nil, ErrChallenge
	}
	return &c, nil
}

// Evidence is what a passing record proves, stored at grade E4.
type Evidence struct {
	Supplier, Endpoint string
	Group              hello.Group
	Suite              uint16
	Retried            bool
	Chain              []string // key type of each certificate, leaf first
	Leaf               *x509.Certificate
	Certs              []*x509.Certificate // the chain as sent, leaf first
	At                 time.Time
}

// clientHello returns the random and server name of the first ClientHello.
// Every length is checked: an upload can come from anyone.
func clientHello(toServer []byte) (random []byte, sni string, err error) {
	bad := errors.New("malformed ClientHello")
	if len(toServer) < 9 || toServer[0] != 22 || toServer[5] != 1 {
		return nil, "", errors.New("no ClientHello")
	}
	n := int(binary.BigEndian.Uint16(toServer[3:5]))
	if n < 4+2+32+1 || len(toServer) < 5+n {
		return nil, "", bad
	}
	b := toServer[9 : 5+n]
	random = b[2:34]
	off := 34
	skip := func(width int) bool { // skip a length-prefixed field
		if off+width > len(b) {
			return false
		}
		l := 0
		for i := 0; i < width; i++ {
			l = l<<8 | int(b[off+i])
		}
		off += width + l
		return off <= len(b)
	}
	if !skip(1) || !skip(2) || !skip(1) { // session id, suites, compression
		return nil, "", bad
	}
	if off+2 > len(b) {
		return random, "", nil
	}
	ext := b[off+2:]
	for len(ext) >= 4 {
		t, l := binary.BigEndian.Uint16(ext), int(binary.BigEndian.Uint16(ext[2:]))
		if len(ext) < 4+l {
			return nil, "", bad
		}
		if t == 0 && l >= 5 {
			sni = string(ext[4+5 : 4+l])
		}
		ext = ext[4+l:]
	}
	return random, sni, nil
}

// Check verifies an uploaded record against the challenge store.
func Check(r *Record, s Store, now time.Time) (ev *Evidence, err error) {
	defer func() {
		if p := recover(); p != nil {
			ev, err = nil, fmt.Errorf("malformed record: %v", p)
		}
	}()
	return check(r, s, now)
}

func check(r *Record, s Store, now time.Time) (*Evidence, error) {
	random, sni, err := clientHello(r.ToServer)
	if err != nil {
		return nil, err
	}
	var v [32]byte
	copy(v[:], random)
	ch, err := s.Consume(v, now) // (a) our challenge, unexpired, never used before
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(random, ch.Value[:]) != 1 {
		return nil, ErrChallenge
	}
	if sni != ch.Endpoint || r.Name != ch.Endpoint {
		return nil, fmt.Errorf("record is for %q, challenge for %q", sni, ch.Endpoint)
	}
	// (b) the ServerHello's group and share length, by the codec's own checks.
	var hs bytes.Buffer
	for b := r.ToClient; len(b) >= 5; {
		n := 5 + int(binary.BigEndian.Uint16(b[3:5]))
		if n > len(b) {
			break
		}
		if b[0] == 22 {
			hs.Write(b[:n])
		}
		b = b[n:]
	}
	if _, err := hello.Read(&hs); err != nil {
		return nil, fmt.Errorf("server's first message: %w", err)
	}
	// (c) decryption and Finished, (d) CertificateVerify over the transcript.
	res, err := record.Verify(r.ToServer, r.ToClient, string(r.KeyLog))
	if err != nil {
		return nil, err
	}
	// (e) the leaf is valid for the name the challenge was issued for.
	if err := res.Leaf.VerifyHostname(ch.Endpoint); err != nil {
		return nil, err
	}
	if now.Before(res.Leaf.NotBefore) || now.After(res.Leaf.NotAfter) {
		return nil, errors.New("leaf certificate not valid now")
	}
	ev := &Evidence{Supplier: ch.Supplier, Endpoint: ch.Endpoint, Group: hello.Group(res.Group), Suite: res.Suite,
		Retried: res.Retried, Leaf: res.Leaf, Certs: res.Chain, At: now}
	for _, c := range res.Chain {
		ev.Chain = append(ev.Chain, c.PublicKeyAlgorithm.String())
	}
	return ev, nil
}
