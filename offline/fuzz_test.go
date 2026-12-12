package offline

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/e4tls"
)

// FuzzUpload: an upload comes from outside; decoding and checking it must
// return an error, never panic.
func FuzzUpload(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	is := &Issuer{Store: &e4tls.Memory{}, Signer: edSigner{priv}}
	bj, sig, _ := is.Issue("s", "buyer", "t", []Target{{Endpoint: "a.test", Addr: "127.0.0.1:1"}}, 2, time.Hour, time.Now())
	b, _ := Open(bj, sig, "Ed25519", func(alg, kid string, m, s []byte) bool { return ed25519.Verify(pub, m, s) })
	f.Add(Encode(Run(b, bj, func(string, string, [32]byte) (*e4tls.Record, error) {
		return &e4tls.Record{Name: "a.test", ToServer: []byte{22, 3, 1, 0, 4, 1, 0, 0, 0}}, nil
	}, time.Now)))
	f.Fuzz(func(t *testing.T, up []byte) {
		log, err := Decode(up)
		if err != nil {
			return
		}
		Accept(bj, sig, log, "Ed25519", func(alg, kid string, m, s []byte) bool { return ed25519.Verify(pub, m, s) }, &e4tls.Memory{}, time.Now())
	})
}
