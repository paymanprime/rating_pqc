// Package webauthntest is a software authenticator for tests: it makes
// registrations and assertions as a browser and a passkey would.
package webauthntest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
)

// Authenticator holds one ES256 credential.
type Authenticator struct {
	Key   *ecdsa.PrivateKey
	ID    []byte
	Count uint32
	Flags byte // 0x05: user present and verified
}

// New makes an authenticator with a fresh key.
func New() *Authenticator {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &Authenticator{Key: k, ID: id, Flags: 0x05}
}

func head(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	}
	return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
}

func cborInt(v int) []byte {
	if v >= 0 {
		return head(0, v)
	}
	return head(1, -1-v)
}

func cborBytes(b []byte) []byte { return append(head(2, len(b)), b...) }
func cborText(s string) []byte  { return append(head(3, len(s)), s...) }

// COSE is the credential's public key as a COSE_Key.
func (a *Authenticator) COSE() []byte {
	raw, _ := a.Key.PublicKey.ECDH()
	b := raw.Bytes()
	out := head(5, 5)
	out = append(append(out, cborInt(1)...), cborInt(2)...)
	out = append(append(out, cborInt(3)...), cborInt(-7)...)
	out = append(append(out, cborInt(-1)...), cborInt(1)...)
	out = append(append(out, cborInt(-2)...), cborBytes(b[1:33])...)
	out = append(append(out, cborInt(-3)...), cborBytes(b[33:])...)
	return out
}

func (a *Authenticator) authData(rpID string, cred bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	b := append([]byte(nil), h[:]...)
	f := a.Flags
	if cred {
		f |= 0x40
	}
	b = append(b, f)
	b = binary.BigEndian.AppendUint32(b, a.Count)
	if cred {
		b = append(b, make([]byte, 16)...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(a.ID)))
		b = append(append(b, a.ID...), a.COSE()...)
	}
	return b
}

// ClientData is what the browser signs over.
func ClientData(typ string, challenge []byte, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": origin})
	return b
}

// Create answers navigator.credentials.create.
func (a *Authenticator) Create(rpID, origin string, challenge []byte) (clientData, attestation []byte) {
	clientData = ClientData("webauthn.create", challenge, origin)
	att := head(5, 3)
	att = append(append(att, cborText("fmt")...), cborText("none")...)
	att = append(append(att, cborText("attStmt")...), head(5, 0)...)
	att = append(append(att, cborText("authData")...), cborBytes(a.authData(rpID, true))...)
	return clientData, att
}

// Get answers navigator.credentials.get.
func (a *Authenticator) Get(rpID, origin string, challenge []byte) (clientData, authData, sig []byte) {
	a.Count++
	clientData = ClientData("webauthn.get", challenge, origin)
	authData = a.authData(rpID, false)
	ch := sha256.Sum256(clientData)
	d := sha256.Sum256(append(append([]byte(nil), authData...), ch[:]...))
	sig, _ = ecdsa.SignASN1(rand.Reader, a.Key, d[:])
	return clientData, authData, sig
}
