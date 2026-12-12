package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"sort"
	"testing"
)

// ---------------------------------------------------------------- a CBOR encoder for the tests

func head(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	case n < 65536:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
	b := make([]byte, 5)
	b[0] = major<<5 | 26
	binary.BigEndian.PutUint32(b[1:], uint32(n))
	return b
}

func enc(v any) []byte {
	switch x := v.(type) {
	case int:
		if x >= 0 {
			return head(0, uint64(x))
		}
		return head(1, uint64(-1-x))
	case []byte:
		return append(head(2, uint64(len(x))), x...)
	case string:
		return append(head(3, uint64(len(x))), x...)
	case kv:
		out := head(5, uint64(len(x)))
		for _, p := range x {
			out = append(out, enc(p.k)...)
			out = append(out, enc(p.v)...)
		}
		return out
	}
	panic("enc")
}

type kv []struct{ k, v any }

// ---------------------------------------------------------------- a soft authenticator

type authenticator struct {
	alg   int
	priv  crypto.Signer
	id    []byte
	count uint32
	flags byte
}

func newAuthenticator(t *testing.T, alg int) *authenticator {
	a := &authenticator{alg: alg, id: make([]byte, 32), flags: flagUP | flagUV}
	rand.Read(a.id) //nolint:errcheck
	switch alg {
	case ES256:
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		a.priv = k
	case EdDSA:
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		a.priv = k
	case RS256:
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		a.priv = k
	}
	return a
}

func (a *authenticator) cose() []byte {
	switch k := a.priv.Public().(type) {
	case *ecdsa.PublicKey:
		raw, _ := k.ECDH()
		b := raw.Bytes()
		return enc(kv{{1, 2}, {3, ES256}, {-1, 1}, {-2, b[1:33]}, {-3, b[33:]}})
	case ed25519.PublicKey:
		return enc(kv{{1, 1}, {3, EdDSA}, {-1, 6}, {-2, []byte(k)}})
	case *rsa.PublicKey:
		return enc(kv{{1, 3}, {3, RS256}, {-1, k.N.Bytes()}, {-2, big.NewInt(int64(k.E)).Bytes()}})
	}
	panic("cose")
}

func (a *authenticator) authData(rpID string, withCred bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	b := append([]byte(nil), h[:]...)
	f := a.flags
	if withCred {
		f |= flagAT
	}
	b = append(b, f)
	b = binary.BigEndian.AppendUint32(b, a.count)
	if withCred {
		b = append(b, make([]byte, 16)...) // AAGUID
		b = binary.BigEndian.AppendUint16(b, uint16(len(a.id)))
		b = append(b, a.id...)
		b = append(b, a.cose()...)
	}
	return b
}

func client(typ string, challenge []byte, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": origin, "crossOrigin": false})
	return b
}

func (a *authenticator) create(rpID, origin string, challenge []byte) (cd, att []byte) {
	cd = client("webauthn.create", challenge, origin)
	att = enc(kv{{"fmt", "none"}, {"attStmt", kv{}}, {"authData", a.authData(rpID, true)}})
	return
}

func (a *authenticator) get(rpID, origin string, challenge []byte) (cd, ad, sig []byte) {
	a.count++
	cd = client("webauthn.get", challenge, origin)
	ad = a.authData(rpID, false)
	h := sha256.Sum256(cd)
	msg := append(append([]byte(nil), ad...), h[:]...)
	switch k := a.priv.(type) {
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, msg)
	default:
		d := sha256.Sum256(msg)
		sig, _ = k.Sign(rand.Reader, d[:], crypto.SHA256)
	}
	return
}

var rp = RP{ID: "pqr.example", Origin: "https://pqr.example"}

func challenge() []byte {
	b := make([]byte, 32)
	rand.Read(b) //nolint:errcheck
	return b
}

func TestRegisterAndAssert(t *testing.T) {
	for _, alg := range []int{ES256, EdDSA, RS256} {
		a := newAuthenticator(t, alg)
		ch := challenge()
		cd, att := a.create(rp.ID, rp.Origin, ch)
		cred, err := rp.Register(ch, cd, att)
		if err != nil || cred.Alg != alg || !bytes.Equal(cred.ID, a.id) {
			t.Fatalf("alg %d: %v", alg, err)
		}
		ch2 := challenge()
		cd, ad, sig := a.get(rp.ID, rp.Origin, ch2)
		n, err := rp.Assert(ch2, *cred, cd, ad, sig)
		if err != nil || n != 1 {
			t.Fatalf("alg %d: assert %v %d", alg, err, n)
		}
		cred.Count = n
		// Replayed with the same counter: refused.
		if _, err := rp.Assert(ch2, *cred, cd, ad, sig); err == nil {
			t.Errorf("alg %d: a replayed assertion was accepted", alg)
		}
		// A tampered signature.
		cd, ad, sig = a.get(rp.ID, rp.Origin, ch2)
		sig[len(sig)-1] ^= 1
		if _, err := rp.Assert(ch2, *cred, cd, ad, sig); err == nil {
			t.Errorf("alg %d: a bad signature was accepted", alg)
		}
	}
}

func TestRefusals(t *testing.T) {
	a := newAuthenticator(t, ES256)
	ch := challenge()
	other := challenge()
	cases := map[string]func() ([]byte, []byte, []byte){
		"another challenge": func() ([]byte, []byte, []byte) { cd, att := a.create(rp.ID, rp.Origin, other); return ch, cd, att },
		"another origin": func() ([]byte, []byte, []byte) {
			cd, att := a.create(rp.ID, "https://evil.example", ch)
			return ch, cd, att
		},
		"another RP": func() ([]byte, []byte, []byte) {
			cd, att := a.create("evil.example", rp.Origin, ch)
			return ch, cd, att
		},
		"a get, not a create": func() ([]byte, []byte, []byte) {
			_, att := a.create(rp.ID, rp.Origin, ch)
			return ch, client("webauthn.get", ch, rp.Origin), att
		},
		"no user verification": func() ([]byte, []byte, []byte) {
			b := *a
			b.flags = flagUP
			cd, att := b.create(rp.ID, rp.Origin, ch)
			return ch, cd, att
		},
		"trailing bytes": func() ([]byte, []byte, []byte) {
			cd, att := a.create(rp.ID, rp.Origin, ch)
			return ch, cd, append(att, 0)
		},
		"a P-384 key": func() ([]byte, []byte, []byte) {
			k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			raw, _ := k.PublicKey.ECDH()
			cose := enc(kv{{1, 2}, {3, ES256}, {-1, 2}, {-2, raw.Bytes()[1:49]}, {-3, raw.Bytes()[49:]}})
			h := sha256.Sum256([]byte(rp.ID))
			ad := append(append(h[:], flagUP|flagUV|flagAT, 0, 0, 0, 0), make([]byte, 16)...)
			ad = binary.BigEndian.AppendUint16(ad, 16)
			ad = append(append(ad, make([]byte, 16)...), cose...)
			return ch, client("webauthn.create", ch, rp.Origin), enc(kv{{"fmt", "none"}, {"attStmt", kv{}}, {"authData", ad}})
		},
	}
	names := make([]string, 0, len(cases))
	for n := range cases {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c, cd, att := cases[n]()
		if _, err := rp.Register(c, cd, att); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", n, err)
		}
	}
}

func TestCBORLimits(t *testing.T) {
	deep := []byte{}
	for i := 0; i < 20; i++ {
		deep = append(deep, 0x81) // array of one
	}
	deep = append(deep, 0)
	for name, b := range map[string][]byte{
		"empty": {}, "indefinite": {0x9f, 0xff}, "huge length": {0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"tag": {0xc0, 0}, "float": {0xfa, 0, 0, 0, 0}, "deep": deep, "duplicate key": enc(kv{{1, 1}, {1, 2}}),
		"short": {0x58, 10, 1, 2},
	} {
		if _, _, err := decodeCBOR(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func FuzzParse(f *testing.F) {
	a := newAuthenticator(&testing.T{}, ES256)
	ch := challenge()
	_, att := a.create(rp.ID, rp.Origin, ch)
	f.Add(att)
	f.Add(a.cose())
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, _ = decodeCBOR(b)
		_, _, _ = ParseKey(b)
		_, _ = parseAuthData(b, false)
		_, _ = rp.Register(ch, client("webauthn.create", ch, rp.Origin), b)
	})
}
