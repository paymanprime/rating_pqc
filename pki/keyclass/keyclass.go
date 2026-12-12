// Package keyclass names public keys the way the index, the classifier and
// reports do: "ecdsa-p256", "ecdsa-p384", "rsa-2048", "ed25519", "mldsa-65".
package keyclass

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
)

// ML-DSA algorithm identifiers (NIST CSOR; RFC 9881). Matched on the SPKI so
// the result does not depend on which Go release parses the key.
var mldsaOIDs = map[string]string{
	"2.16.840.1.101.3.4.3.17": "mldsa-44",
	"2.16.840.1.101.3.4.3.18": "mldsa-65",
	"2.16.840.1.101.3.4.3.19": "mldsa-87",
}

// Of names a parsed public key; spki is used when the key type is not one the
// standard library parses.
func Of(pub any, spki []byte) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve.Params().Name {
		case "P-256":
			return "ecdsa-p256"
		case "P-384":
			return "ecdsa-p384"
		case "P-521":
			return "ecdsa-p521"
		}
		return "ecdsa-other"
	case *rsa.PublicKey:
		return fmt.Sprintf("rsa-%d", k.N.BitLen())
	case ed25519.PublicKey:
		return "ed25519"
	}
	var s struct {
		Alg struct {
			OID asn1.ObjectIdentifier
		}
		Key asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &s); err == nil {
		if name, ok := mldsaOIDs[s.Alg.OID.String()]; ok {
			return name
		}
	}
	return "unknown"
}

// OfCert names a certificate's subject public key.
func OfCert(c *x509.Certificate) string { return Of(c.PublicKey, c.RawSubjectPublicKeyInfo) }

// SPKISHA256 is the SHA-256 of a certificate's SubjectPublicKeyInfo: the same
// key under two certificates (a cross-certificate) has the same value.
func SPKISHA256(c *x509.Certificate) [32]byte { return sha256.Sum256(c.RawSubjectPublicKeyInfo) }

// IsP256 reports whether a key class is ECDSA on P-256, the subject of Chrome's
// rule for CA keys from 15 March 2027.
func IsP256(class string) bool { return class == "ecdsa-p256" }
