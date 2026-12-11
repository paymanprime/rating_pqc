package record

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
)

// verifySig checks a TLS 1.3 CertificateVerify signature. ML-DSA schemes are
// checked on Go 1.27 and later (sig_mldsa.go).
func verifySig(pub any, scheme uint16, content, sig []byte) error {
	digest := func(h crypto.Hash) []byte {
		switch h {
		case crypto.SHA256:
			d := sha256.Sum256(content)
			return d[:]
		case crypto.SHA384:
			d := sha512.Sum384(content)
			return d[:]
		}
		d := sha512.Sum512(content)
		return d[:]
	}
	switch scheme {
	case 0x0403, 0x0503, 0x0603: // ecdsa_secp256r1_sha256, secp384r1_sha384, secp521r1_sha512
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("scheme and key type differ")
		}
		h := map[uint16]crypto.Hash{0x0403: crypto.SHA256, 0x0503: crypto.SHA384, 0x0603: crypto.SHA512}[scheme]
		if !ecdsa.VerifyASN1(k, digest(h), sig) {
			return errors.New("bad ECDSA signature")
		}
		return nil
	case 0x0804, 0x0805, 0x0806: // rsa_pss_rsae_sha256, sha384, sha512
		k, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("scheme and key type differ")
		}
		h := map[uint16]crypto.Hash{0x0804: crypto.SHA256, 0x0805: crypto.SHA384, 0x0806: crypto.SHA512}[scheme]
		return rsa.VerifyPSS(k, h, digest(h), sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case 0x0807:
		k, ok := pub.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(k, content, sig) {
			return errors.New("bad Ed25519 signature")
		}
		return nil
	case 0x0904, 0x0905, 0x0906: // ML-DSA-44, -65, -87
		return verifyMLDSA(pub, content, sig)
	}
	return fmt.Errorf("%w: signature scheme 0x%04X", ErrUnsupported, scheme)
}
