// Package webauthn checks passkey registrations and sign-in assertions (W3C
// Web Authentication, level 2) for ES256, EdDSA and RS256 credentials, with
// the standard library only (Stage 4 plan, "Single sign-on and WebAuthn":
// passkeys are offered to every user and required for owners and signers).
//
// Attestation is not checked: we ask browsers for none, and a passkey's
// provenance is not what it proves. What is checked: the challenge we
// issued, the origin, the relying party, user presence and verification,
// the credential's key and, for an assertion, the signature and counter.
package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// COSE algorithms accepted.
const (
	ES256 = -7
	EdDSA = -8
	RS256 = -257
)

// Flags in authenticator data.
const (
	flagUP = 0x01
	flagUV = 0x04
	flagAT = 0x40
	flagED = 0x80
)

// RP is the relying party: our host name and origin.
type RP struct {
	ID     string // pqr.example
	Origin string // https://pqr.example
	Name   string
}

// ErrInvalid wraps every refusal.
var ErrInvalid = errors.New("webauthn: not accepted")

func bad(f string, a ...any) error { return fmt.Errorf("%w: "+f, append([]any{ErrInvalid}, a...)...) }

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func (rp RP) checkClient(raw []byte, typ string, challenge []byte) error {
	var c clientData
	if err := json.Unmarshal(raw, &c); err != nil {
		return bad("client data is not JSON")
	}
	got, err := base64.RawURLEncoding.DecodeString(c.Challenge)
	switch {
	case c.Type != typ:
		return bad("client data type %q, want %q", c.Type, typ)
	case err != nil || subtle.ConstantTimeCompare(got, challenge) != 1 || len(challenge) != 32:
		return bad("not the challenge we issued")
	case c.Origin != rp.Origin:
		return bad("origin %q, want %q", c.Origin, rp.Origin)
	case c.CrossOrigin:
		return bad("made in a cross-origin frame")
	}
	return nil
}

type authData struct {
	rpIDHash []byte
	flags    byte
	count    uint32
	credID   []byte
	coseKey  []byte
}

func parseAuthData(b []byte, wantCred bool) (*authData, error) {
	if len(b) < 37 {
		return nil, bad("authenticator data too short")
	}
	a := &authData{rpIDHash: b[:32], flags: b[32], count: binary.BigEndian.Uint32(b[33:37])}
	rest := b[37:]
	if a.flags&flagAT != 0 {
		if len(rest) < 18 {
			return nil, bad("attested credential data too short")
		}
		n := u16(rest[16:18])
		if n < 16 || n > 1023 || len(rest) < 18+n {
			return nil, bad("credential identifier length %d", n)
		}
		a.credID = rest[18 : 18+n]
		_, used, err := decodeCBOR(rest[18+n:])
		if err != nil {
			return nil, bad("credential public key: %v", err)
		}
		a.coseKey = rest[18+n : 18+n+used]
		rest = rest[18+n+used:]
	} else if wantCred {
		return nil, bad("no attested credential")
	}
	if a.flags&flagED != 0 {
		_, used, err := decodeCBOR(rest)
		if err != nil {
			return nil, bad("extensions: %v", err)
		}
		rest = rest[used:]
	}
	if len(rest) != 0 {
		return nil, bad("trailing bytes in authenticator data")
	}
	return a, nil
}

func (rp RP) checkAuth(a *authData) error {
	want := sha256.Sum256([]byte(rp.ID))
	switch {
	case subtle.ConstantTimeCompare(a.rpIDHash, want[:]) != 1:
		return bad("made for another relying party")
	case a.flags&flagUP == 0:
		return bad("the user was not present")
	case a.flags&flagUV == 0:
		return bad("the user was not verified (PIN or biometric)")
	}
	return nil
}

// Credential is a registered passkey.
type Credential struct {
	ID        []byte
	PublicKey []byte // COSE_Key, as stored
	Alg       int
	Count     uint32
}

// Register checks a registration (navigator.credentials.create) against the
// challenge we issued.
func (rp RP) Register(challenge, clientDataJSON, attestationObject []byte) (*Credential, error) {
	if err := rp.checkClient(clientDataJSON, "webauthn.create", challenge); err != nil {
		return nil, err
	}
	v, used, err := decodeCBOR(attestationObject)
	if err != nil || used != len(attestationObject) {
		return nil, bad("attestation object is not one CBOR map")
	}
	m, ok := v.(map[any]any)
	if !ok {
		return nil, bad("attestation object is not a map")
	}
	raw, ok := m["authData"].([]byte)
	if _, isText := m["fmt"].(string); !ok || !isText {
		return nil, bad("attestation object lacks fmt or authData")
	}
	a, err := parseAuthData(raw, true)
	if err != nil {
		return nil, err
	}
	if err := rp.checkAuth(a); err != nil {
		return nil, err
	}
	alg, _, err := ParseKey(a.coseKey)
	if err != nil {
		return nil, err
	}
	return &Credential{ID: append([]byte(nil), a.credID...), PublicKey: append([]byte(nil), a.coseKey...), Alg: alg, Count: a.count}, nil
}

// Assert checks a sign-in assertion (navigator.credentials.get) for a
// stored credential and returns the authenticator's new counter. The caller
// refuses a counter that did not grow (a cloned key), unless both are zero.
func (rp RP) Assert(challenge []byte, cred Credential, clientDataJSON, authenticatorData, signature []byte) (uint32, error) {
	if err := rp.checkClient(clientDataJSON, "webauthn.get", challenge); err != nil {
		return 0, err
	}
	a, err := parseAuthData(authenticatorData, false)
	if err != nil {
		return 0, err
	}
	if err := rp.checkAuth(a); err != nil {
		return 0, err
	}
	alg, pub, err := ParseKey(cred.PublicKey)
	if err != nil {
		return 0, err
	}
	if alg != cred.Alg {
		return 0, bad("the stored algorithm does not match the key")
	}
	ch := sha256.Sum256(clientDataJSON)
	msg := append(append([]byte(nil), authenticatorData...), ch[:]...)
	if !verify(alg, pub, msg, signature) {
		return 0, bad("the signature does not verify")
	}
	if !(a.count == 0 && cred.Count == 0) && a.count <= cred.Count {
		return 0, bad("the counter did not grow: the key may have been copied")
	}
	return a.count, nil
}

// ParseKey reads a COSE_Key (RFC 9053) of an accepted algorithm.
func ParseKey(cose []byte) (int, crypto.PublicKey, error) {
	v, used, err := decodeCBOR(cose)
	if err != nil || used != len(cose) {
		return 0, nil, bad("public key is not one CBOR map")
	}
	m, ok := v.(map[any]any)
	if !ok {
		return 0, nil, bad("public key is not a map")
	}
	i := func(k int64) (int64, bool) { x, ok := m[k].(int64); return x, ok }
	bs := func(k int64) []byte { x, _ := m[k].([]byte); return x }
	kty, _ := i(1)
	alg, _ := i(3)
	switch {
	case alg == ES256 && kty == 2:
		if crv, _ := i(-1); crv != 1 {
			return 0, nil, bad("ES256 key on curve %d, want P-256", crv)
		}
		x, y := bs(-2), bs(-3)
		if len(x) != 32 || len(y) != 32 {
			return 0, nil, bad("ES256 coordinates")
		}
		k, err := p256Key(append(append([]byte{4}, x...), y...))
		if err != nil {
			return 0, nil, bad("ES256 point not on the curve")
		}
		return ES256, k, nil
	case alg == EdDSA && kty == 1:
		if crv, _ := i(-1); crv != 6 {
			return 0, nil, bad("EdDSA key on curve %d, want Ed25519", crv)
		}
		x := bs(-2)
		if len(x) != ed25519.PublicKeySize {
			return 0, nil, bad("Ed25519 key length")
		}
		return EdDSA, ed25519.PublicKey(x), nil
	case alg == RS256 && kty == 3:
		n, e := bs(-1), bs(-2)
		if len(n) < 256 || len(n) > 512 || len(e) == 0 || len(e) > 4 {
			return 0, nil, bad("RSA key of %d bits", 8*len(n))
		}
		ev := new(big.Int).SetBytes(e)
		if ev.Int64() < 3 || ev.Int64()%2 == 0 {
			return 0, nil, bad("RSA exponent")
		}
		return RS256, &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(ev.Int64())}, nil
	}
	return 0, nil, bad("key type %d with algorithm %d is not accepted", kty, alg)
}

func verify(alg int, pub crypto.PublicKey, msg, sig []byte) bool {
	switch alg {
	case ES256:
		h := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), h[:], sig)
	case EdDSA:
		return ed25519.Verify(pub.(ed25519.PublicKey), msg, sig)
	case RS256:
		h := sha256.Sum256(msg)
		return rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, h[:], sig) == nil
	}
	return false
}

// Equal reports whether two credential identifiers are the same.
func Equal(a, b []byte) bool { return bytes.Equal(a, b) }
