// Package sign signs regulator-pack manifests with ML-DSA-65 (FIPS 204)
// under the context string "pqr.example export manifest v1", using a key
// held in AWS KMS (Stage 4 plan, "Regulator pack"). KMS signs ML-DSA either
// a raw message of up to 4 KB with an empty context, or an externally
// computed message representative mu; we compute mu, so the signature binds
// our context and the manifest may be any size:
//
//	tr = SHAKE256(pk, 64)
//	mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || M, 64)
//
// which is FIPS 204's pure ML-DSA, so crypto/mldsa's Verify with the same
// context accepts the signature (tested on Go 1.27).
package sign

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
)

// Alg names the signature in a manifest.
const Alg = "ML-DSA-65"

// PublicKeySize is ML-DSA-65's public key size.
const PublicKeySize = 1952

// OID is id-ml-dsa-65 (NIST CSOR, RFC 9881).
var OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}

// ParseSPKI reads an ML-DSA-65 public key from a DER SubjectPublicKeyInfo,
// as KMS's GetPublicKey returns it.
func ParseSPKI(der []byte) ([]byte, error) {
	var spki struct {
		Alg struct {
			OID    asn1.ObjectIdentifier
			Params asn1.RawValue `asn1:"optional"`
		}
		Key asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil {
		return nil, fmt.Errorf("sign: public key: %w", err)
	}
	if len(rest) > 0 || !spki.Alg.OID.Equal(OID) || len(spki.Alg.Params.FullBytes) > 0 {
		return nil, errors.New("sign: not an ML-DSA-65 public key")
	}
	if spki.Key.BitLength != 8*PublicKeySize {
		return nil, fmt.Errorf("sign: ML-DSA-65 public key of %d bits", spki.Key.BitLength)
	}
	return spki.Key.Bytes, nil
}

// SPKI encodes an ML-DSA-65 public key as DER SubjectPublicKeyInfo, for
// publication (PEM "PUBLIC KEY").
func SPKI(pk []byte) ([]byte, error) {
	if len(pk) != PublicKeySize {
		return nil, errors.New("sign: wrong public key size")
	}
	return asn1.Marshal(struct {
		Alg struct{ OID asn1.ObjectIdentifier }
		Key asn1.BitString
	}{struct{ OID asn1.ObjectIdentifier }{OID}, asn1.BitString{Bytes: pk, BitLength: 8 * len(pk)}})
}

// ExternalMu is FIPS 204's message representative for pure ML-DSA with a
// context string.
func ExternalMu(pk []byte, ctx string, msg []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, errors.New("sign: context longer than 255 bytes")
	}
	h := sha3.NewSHAKE256()
	h.Write(pk)
	tr := make([]byte, 64)
	h.Read(tr)
	h = sha3.NewSHAKE256()
	h.Write(tr)
	h.Write([]byte{0, byte(len(ctx))})
	h.Write([]byte(ctx))
	h.Write(msg)
	mu := make([]byte, 64)
	h.Read(mu)
	return mu, nil
}

// KeyID names a public key in a manifest: a label and the first 16 hex
// digits of the SHA-256 of its encoding, so a verifier picks the right
// published key and a rotated key cannot be mistaken for the old one.
func KeyID(label string, pk []byte) string {
	s := sha256.Sum256(pk)
	return label + ":" + hex.EncodeToString(s[:8])
}

// KMS signs with an ML-DSA-65 key in KMS.
type KMS struct {
	C     *awsapi.Client
	Key   string // key ID, ARN or alias
	Label string // published name, e.g. "pqr-export-2027"

	mu sync.Mutex
	pk []byte
}

// PublicKey fetches and checks the key's public half. A good answer is kept;
// a failure is tried again on the next call.
func (k *KMS) PublicKey(ctx context.Context) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.pk != nil {
		return k.pk, nil
	}
	der, spec, err := k.C.KMSPublicKey(ctx, k.Key)
	if err != nil {
		return nil, err
	}
	if spec != "ML_DSA_65" {
		return nil, fmt.Errorf("sign: key spec %s, want ML_DSA_65", spec)
	}
	pk, err := ParseSPKI(der)
	if err != nil {
		return nil, err
	}
	k.pk = pk
	return pk, nil
}

// SignManifest signs a manifest's canonical bytes under manifest.Context.
func (k *KMS) SignManifest(ctx context.Context, msg []byte) (manifest.Signature, error) {
	return k.SignContext(ctx, manifest.Context, msg)
}

// AuditContext is the ML-DSA context of an audit checkpoint (Stage 6), so a
// checkpoint signature can never pass as a manifest's, or the reverse.
const AuditContext = "pqr.example audit checkpoint v1"

// SignContext signs msg under a context string.
func (k *KMS) SignContext(ctx context.Context, context string, msg []byte) (manifest.Signature, error) {
	pk, err := k.PublicKey(ctx)
	if err != nil {
		return manifest.Signature{}, err
	}
	mu, err := ExternalMu(pk, context, msg)
	if err != nil {
		return manifest.Signature{}, err
	}
	sig, err := k.C.KMSSign(ctx, k.Key, mu, "EXTERNAL_MU", "ML_DSA_SHAKE_256")
	if err != nil {
		return manifest.Signature{}, err
	}
	if len(sig) != 3309 {
		return manifest.Signature{}, fmt.Errorf("sign: KMS returned %d bytes, not an ML-DSA-65 signature", len(sig))
	}
	if Available && !VerifyContext(pk, context, msg, sig) {
		return manifest.Signature{}, errors.New("sign: KMS's signature does not verify under the context")
	}
	return manifest.Signature{Alg: Alg, KeyID: KeyID(k.Label, pk), Sig: sig}, nil
}

// Ed25519KMS signs with an Ed25519 key in KMS (key spec
// ECC_NIST_EDWARDS25519, ED25519_SHA_512 over the raw message): the
// signature beside ML-DSA for receivers whose tools lack ML-DSA (Stage 6,
// audit checkpoints).
type Ed25519KMS struct {
	C     *awsapi.Client
	Key   string
	Label string

	mu sync.Mutex
	pk ed25519.PublicKey
}

// PublicKey fetches and checks the key's public half.
func (k *Ed25519KMS) PublicKey(ctx context.Context) (ed25519.PublicKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.pk != nil {
		return k.pk, nil
	}
	der, spec, err := k.C.KMSPublicKey(ctx, k.Key)
	if err != nil {
		return nil, err
	}
	if spec != "ECC_NIST_EDWARDS25519" {
		return nil, fmt.Errorf("sign: key spec %s, want ECC_NIST_EDWARDS25519", spec)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pk, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("sign: not an Ed25519 key")
	}
	k.pk = pk
	return pk, nil
}

// Sign signs msg, and checks the signature before returning it.
func (k *Ed25519KMS) Sign(ctx context.Context, msg []byte) (manifest.Signature, error) {
	pk, err := k.PublicKey(ctx)
	if err != nil {
		return manifest.Signature{}, err
	}
	sig, err := k.C.KMSSign(ctx, k.Key, msg, "RAW", "ED25519_SHA_512")
	if err != nil {
		return manifest.Signature{}, err
	}
	if !ed25519.Verify(pk, msg, sig) {
		return manifest.Signature{}, errors.New("sign: KMS's Ed25519 signature does not verify")
	}
	return manifest.Signature{Alg: "Ed25519", KeyID: KeyID(k.Label, pk), Sig: sig}, nil
}

// Verifier returns a manifest.Verifier for published ML-DSA-65 keys, by
// key ID (KeyID). Before Go 1.27 nothing verifies.
func Verifier(keys map[string][]byte) manifest.Verifier {
	return func(alg, keyID string, msg, sig []byte) bool {
		pk, ok := keys[keyID]
		return alg == Alg && ok && Verify(pk, msg, sig)
	}
}
