package ourcbom

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/verify/cbom"
	"github.com/paymanprime/rating_pqc/verify/cbom/schema"
)

// Our CBOM, written from what a listener with our server configuration
// serves, is schema-valid and E3 under our own verifier against the
// observation; one that claims a group monitoring does not see is not.
func TestOurCBOMIsE3(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = tlsconfig.ServerConfig(nil)
	srv.TLS.GetCertificate = nil
	srv.StartTLS()
	defer srv.Close()
	chain := []*x509.Certificate{srv.Certificate()}
	b, err := Build("PQC supplier ratings", "R2", []Endpoint{{Name: "pqr.test:443", Groups: Groups, Chain: chain}}, time.Date(2027, 3, 25, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	file, _ := schema.ForSpec("1.7")
	if errs, err := schema.Validate(file, b); err != nil || len(errs) > 0 {
		t.Fatalf("schema: %v %v", err, errs)
	}
	h := sha256.Sum256(chain[0].Raw)
	fps := []string{hex.EncodeToString(h[:])}
	r, err := cbom.Verify(b, []cbom.Observed{{Endpoint: "pqr.test:443", Protocol: "tls", Groups: Groups, CertSHA256: fps}})
	if err != nil || !r.E3 {
		t.Fatalf("E3=%v %v %+v", r != nil && r.E3, err, r)
	}
	r, _ = cbom.Verify(b, []cbom.Observed{{Endpoint: "pqr.test:443", Protocol: "tls", Groups: []string{"X25519MLKEM768", "X25519"}, CertSHA256: fps}})
	if r.E3 {
		t.Error("a CBOM claiming groups not observed passed")
	}
	if !strings.Contains(string(b), `"pqr:endpoint"`) {
		t.Error("no endpoint property")
	}
}
