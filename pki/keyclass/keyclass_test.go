package keyclass

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func TestOf(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	ed, _, _ := ed25519.GenerateKey(rand.Reader)
	for want, k := range map[string]any{"ecdsa-p256": &p256.PublicKey, "ecdsa-p384": &p384.PublicKey, "rsa-2048": &r.PublicKey, "ed25519": ed} {
		spki, _ := x509.MarshalPKIXPublicKey(k)
		if got := Of(k, spki); got != want {
			t.Errorf("got %s want %s", got, want)
		}
	}
	// An ML-DSA-65 SubjectPublicKeyInfo (key bytes are not checked).
	spki, _ := asn1.Marshal(struct {
		Alg pkix.AlgorithmIdentifier
		Key asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}}, asn1.BitString{Bytes: make([]byte, 1952), BitLength: 1952 * 8}})
	if got := Of(nil, spki); got != "mldsa-65" {
		t.Errorf("ML-DSA: %s", got)
	}
	if Of(nil, []byte{1, 2}) != "unknown" {
		t.Error("garbage")
	}
}
