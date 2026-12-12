package dnskey

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/paymanprime/rating_pqc/score"
)

// TestProfileKey: RSA sizes from the key field in both RFC 3110 forms; the
// fixed-size algorithms' lengths checked; a private-use code point refused.
func TestProfileKey(t *testing.T) {
	mod := append([]byte{0x80}, bytes.Repeat([]byte{1}, 255)...) // 2048-bit modulus
	short := []byte{3, 1, 0, 1}                                  // one-byte exponent length
	long := []byte{0, 0, 3, 1, 0, 1}                             // RFC 3110 three-byte form
	for _, c := range []struct {
		k    Key
		want string
	}{
		{Key{Algorithm: 8, Public: append(append([]byte(nil), short...), mod...)}, "rsa 2048 false"},
		{Key{Algorithm: 8, Public: append(append([]byte(nil), long...), mod...)}, "rsa 2048 false"},
		{Key{Algorithm: 5, Public: append(append([]byte(nil), short...), mod[:128]...)}, "rsa 1024 true"},
		{Key{Algorithm: 13, Public: make([]byte, 64)}, "ecdsa P-256"},
		{Key{Algorithm: 13, Public: make([]byte, 63)}, "error"},
		{Key{Algorithm: 14, Public: make([]byte, 96)}, "ecdsa P-384"},
		{Key{Algorithm: 15, Public: make([]byte, 32)}, "ed25519"},
		{Key{Algorithm: 16, Public: make([]byte, 57)}, "ed448"},
		{Key{Algorithm: 3, Public: make([]byte, 100)}, "dsa"},
		{Key{Algorithm: 8, Public: []byte{3, 1, 0, 1}}, "error"}, // no modulus
		{Key{Algorithm: 8, Public: []byte{0}}, "error"},
		{Key{Algorithm: 253, Public: make([]byte, 1312)}, "error"}, // private-use code point
	} {
		k, err := ProfileKey(c.k)
		got := "error"
		if err == nil {
			switch k.Alg {
			case "rsa":
				got = fmt.Sprintf("%s %d %v", k.Alg, k.Bits, k.SHA1)
			case "ecdsa":
				got = k.Alg + " " + k.Param
			default:
				got = k.Alg
			}
		}
		if got != c.want {
			t.Errorf("algorithm %d, %d bytes: got %q, want %q", c.k.Algorithm, len(c.k.Public), got, c.want)
		}
	}
}

// TestAsset: only a validated, signed zone yields an asset; only zone keys
// are read; an unreadable key is reported and the rest still count.
func TestAsset(t *testing.T) {
	p256 := Key{Flags: 257, Algorithm: 13, Public: make([]byte, 64)}
	zsk := Key{Flags: 256, Algorithm: 13, Public: make([]byte, 64)}
	if a, n := Asset(&Result{Zone: "x"}, "x", 0.3); a != nil || n[0] != NoteUnsigned {
		t.Errorf("unsigned: %v %v", a, n)
	}
	if a, n := Asset(&Result{Zone: "x", Keys: []Key{p256}}, "x", 0.3); a != nil || n[0] != NoteIsland {
		t.Errorf("island: %v %v", a, n)
	}
	a, n := Asset(&Result{Zone: "x", Validated: true, Keys: []Key{p256, zsk, {Flags: 0, Algorithm: 8}, {Flags: 256, Algorithm: 253}}}, "dnssec:x", 0.3)
	if a == nil || len(a.Keys) != 2 || a.Kind != score.AssetDNSSEC || !a.Declared || len(n) != 1 {
		t.Errorf("signed: %+v %v", a, n)
	}
	if a, n := Asset(&Result{Zone: "x", Validated: true, Keys: []Key{{Flags: 256, Algorithm: 253}}}, "x", 0.3); a != nil || n[len(n)-1] != NoteNoKey {
		t.Errorf("no scorable key: %v %v", a, n)
	}
}
