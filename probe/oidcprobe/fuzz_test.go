package oidcprobe

import (
	"encoding/json"
	"testing"
)

// FuzzClassify: any key in a published key set is classified or refused,
// never a panic, and an ML-DSA key is accepted only at its exact size.
func FuzzClassify(f *testing.F) {
	for _, s := range []string{`{"kty":"RSA","n":"AQAB"}`, `{"kty":"EC","crv":"P-256"}`, `{"kty":"OKP","crv":"Ed25519"}`,
		`{"kty":"AKP","alg":"ML-DSA-65","pub":"AA"}`, `{"kty":"oct"}`, `{}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var k jwk
		if json.Unmarshal(b, &k) != nil {
			return
		}
		out, err := classify(k)
		if err == nil && out.ProfAlg == "" {
			t.Fatalf("accepted %s without an algorithm", b)
		}
		if err == nil && out.ProfAlg == "ml-dsa" {
			pub, _ := b64(k.Pub)
			if len(pub) != mlDSAPub[k.Alg] {
				t.Fatalf("ML-DSA key of %d bytes accepted as %s", len(pub), k.Alg)
			}
		}
	})
}
