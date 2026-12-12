package sshprobe

import (
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type spent struct {
	mu   sync.Mutex
	used map[[16]byte]bool
}

func (s *spent) consume(c [16]byte, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used == nil {
		s.used = map[[16]byte]bool{}
	}
	if s.used[c] {
		return errors.New("challenge already used")
	}
	s.used[c] = true
	return nil
}

func challenge() (c [16]byte) { rand.Read(c[:]); return }

// TestProveAgainstOpenSSH: evidence from the installed OpenSSH server, with
// each host-key type, and the signed offer read back from the evidence.
func TestProveAgainstOpenSSH(t *testing.T) {
	for _, c := range []struct {
		name, extra string
		keys        []string
		wantKey     string
	}{
		{"Ed25519 host key", "", []string{"ed25519"}, "ssh-ed25519"},
		{"ECDSA P-256 host key", "", []string{"ecdsa:256"}, "ecdsa-sha2-nistp256"},
		{"ECDSA P-384 host key", "", []string{"ecdsa:384"}, "ecdsa-sha2-nistp384"},
		{"RSA-3072 host key", "", []string{"rsa:3072"}, "ssh-rsa"},
		{"NIST ECDH only", "KexAlgorithms ecdh-sha2-nistp384", []string{"ed25519"}, "ssh-ed25519"},
	} {
		addr := sshd(t, c.extra, c.keys...)
		s := &spent{}
		r, err := Prove(addr, challenge(), 5*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		ev, err := Check(r, s.consume)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if ev.HostKey.Type != c.wantKey {
			t.Errorf("%s: host key %s", c.name, ev.HostKey.Type)
		}
		t.Logf("%-22s via %-20s key %s %d %s (%s); signed offer: %v", c.name, r.Kex, ev.HostKey.Type, ev.HostKey.Bits,
			ev.HostKey.Curve, ev.HostKey.Alg, ev.Offer)
		if _, err := Check(r, s.consume); err == nil {
			t.Errorf("%s: replay accepted", c.name)
		}
	}
}

func TestCheckRefusesAltered(t *testing.T) {
	addr := sshd(t, "", "ed25519")
	r0, err := Prove(addr, challenge(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	clone := func() *Record {
		r := *r0
		r.IS = append([]byte{}, r0.IS...)
		r.IC = append([]byte{}, r0.IC...)
		r.Ephemeral = append([]byte{}, r0.Ephemeral...)
		return &r
	}
	// Remove the lattice hybrid from the server's offer: the signature covers it.
	r := clone()
	i := strings.Index(string(r.IS), "sntrup761x25519-sha512@openssh.com,")
	if i < 0 {
		t.Fatal("offer not found")
	}
	r.IS = append(r.IS[:i:i], r.IS[i+len("sntrup761x25519-sha512@openssh.com,"):]...)
	for j := 17; j+4 < len(r.IS); { // fix the first name-list length so the message still parses
		n := int(r.IS[j])<<24 | int(r.IS[j+1])<<16 | int(r.IS[j+2])<<8 | int(r.IS[j+3])
		n -= len("sntrup761x25519-sha512@openssh.com,")
		r.IS[j], r.IS[j+1], r.IS[j+2], r.IS[j+3] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n)
		break
	}
	if _, err := Check(r, (&spent{}).consume); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("altered offer: %v", err)
	} else {
		t.Logf("altered offer refused: %v", err)
	}
	// Another challenge in the cookie than the one recorded.
	r = clone()
	r.IC[5] ^= 1
	if _, err := Check(r, (&spent{}).consume); err == nil {
		t.Error("altered cookie accepted")
	}
	// A different ephemeral key.
	r = clone()
	r.Ephemeral[1] ^= 1 // not byte 0: X25519 clamps its low bits, so flipping bit 0 is the same key
	if _, err := Check(r, (&spent{}).consume); err == nil {
		t.Error("altered ephemeral key accepted")
	}
}

func FuzzCheck(f *testing.F) {
	f.Add([]byte{20}, []byte{20}, []byte{0, 0, 0, 1}, "curve25519-sha256")
	f.Fuzz(func(t *testing.T, ic, is, ks []byte, kex string) {
		Check(&Record{IC: ic, IS: is, KS: ks, Kex: kex, Ephemeral: make([]byte, 32)}, func([16]byte, string) error { return nil })
	})
}
