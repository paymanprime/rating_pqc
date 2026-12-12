package samlmeta

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/score"
)

func cert(t *testing.T, pub crypto.PublicKey, priv crypto.Signer, cn string) string {
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().Add(365 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	b := base64.StdEncoding.EncodeToString(der)
	var lines []string // wrapped at 64 like most IdPs write it
	for len(b) > 64 {
		lines, b = append(lines, b[:64]), b[64:]
	}
	return "\n      " + strings.Join(append(lines, b), "\n      ") + "\n    "
}

func kd(use, c string) string {
	u := ""
	if use != "" {
		u = fmt.Sprintf(` use="%s"`, use)
	}
	return fmt.Sprintf(`<md:KeyDescriptor%s><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`, u, c)
}

func mdEntity(id string, kds ...string) string {
	return fmt.Sprintf(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="%s">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">%s
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`, id, strings.Join(kds, "\n"))
}

func TestParse(t *testing.T) {
	r2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	r4096, _ := rsa.GenerateKey(rand.Reader, 3072)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	sig := cert(t, &r2048.PublicKey, r2048, "signing")
	enc := cert(t, &r4096.PublicKey, r4096, "encryption")
	next := cert(t, &p256.PublicKey, p256, "next signing key")
	ed := cert(t, edPub, edPriv, "ed25519")

	// One IdP, a signing key, an encryption key, and a new key added for rollover.
	r, err := Parse([]byte(mdEntity("https://idp.example.com", kd("signing", sig), kd("encryption", enc), kd("", next))), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Keys) != 2 || r.Keys[0].Key.Alg != "rsa" || r.Keys[0].Key.Bits != 2048 || r.Keys[1].Key.Param != "P-256" || len(r.Skipped) != 1 {
		t.Errorf("got %+v", r)
	}
	a, _ := Asset(r, "idp", 0.6, true)
	t.Logf("IdP with rollover: keys %v; skipped %v", a.Keys, r.Skipped)
	if a.Kind != score.AssetTokenSigning || len(a.Keys) != 2 {
		t.Errorf("asset %+v", a)
	}

	// A federation file: pick the entity by ID.
	fed := `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">` +
		strings.ReplaceAll(mdEntity("https://a.example", kd("signing", sig)), `<?xml version="1.0"?>`, "") +
		mdEntity("https://b.example", kd("signing", ed)) + `</md:EntitiesDescriptor>`
	r, err = Parse([]byte(fed), "https://b.example")
	if err != nil || len(r.Keys) != 1 || r.Keys[0].Key.Alg != "ed25519" {
		t.Errorf("federation: %+v %v", r, err)
	}
	if _, err := Parse([]byte(fed), ""); err == nil {
		t.Error("federation without an entity ID should be refused")
	}

	// A service provider's metadata is not an IdP.
	sp := strings.ReplaceAll(mdEntity("https://sp.example", kd("signing", sig)), "IDPSSODescriptor", "SPSSODescriptor")
	if _, err := Parse([]byte(sp), ""); err == nil || !strings.Contains(err.Error(), "not an identity provider") {
		t.Errorf("SP metadata: %v", err)
	}

	// Entities are never expanded: an internal entity and an external one are both refused.
	for _, x := range []string{
		`<!DOCTYPE md [<!ENTITY x "https://evil.example">]>` + strings.Replace(mdEntity("&x;", kd("signing", sig)), "", "", 1),
		`<!DOCTYPE md [<!ENTITY x SYSTEM "file:///etc/passwd">]>` + mdEntity("&x;", kd("signing", sig)),
	} {
		if r, err := Parse([]byte(x), ""); err == nil {
			t.Errorf("entity accepted: %+v", r)
		}
	}
	// Bad base64 and a non-certificate are skipped, not fatal.
	r, err = Parse([]byte(mdEntity("https://c.example", kd("signing", "%%%"), kd("signing", "AAAA"), kd("signing", sig))), "")
	if err != nil || len(r.Keys) != 1 || len(r.Skipped) != 2 {
		t.Errorf("skips: %+v %v", r, err)
	}
}

func TestFetch(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	doc := mdEntity("https://idp.example.com", kd("signing", cert(t, &k.PublicKey, k, "p384")))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(doc)) }))
	defer srv.Close()
	r, err := Fetch(context.Background(), srv.Client(), srv.URL+"/metadata", []string{"127.0.0.1"}, "")
	if err != nil || len(r.Keys) != 1 || r.Keys[0].Key.Param != "P-384" {
		t.Errorf("fetch: %+v %v", r, err)
	}
	if _, err := Fetch(context.Background(), srv.Client(), srv.URL+"/metadata", []string{"supplier.example"}, ""); err == nil {
		t.Error("metadata off the supplier's domains was fetched")
	}
	if _, err := Fetch(context.Background(), srv.Client(), strings.Replace(srv.URL, "https", "http", 1), []string{"127.0.0.1"}, ""); err == nil {
		t.Error("plain HTTP accepted")
	}
}

func TestOnDomains(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://idp.supplier.example/metadata": true,
		"https://supplier.example./md":          true,
		"https://SUPPLIER.example/md":           true,
		"https://evil-supplier.example/md":      false,
		"https://supplier.example.evil.test/md": false,
		"http://supplier.example/md":            false,
		"https://user@supplier.example/md":      false,
		"https://okta.example/app/supplier/sso": false,
		"file:///etc/passwd":                    false,
	} {
		if err := OnDomains(u, []string{"supplier.example"}); (err == nil) != ok {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(mdEntity("x", kd("signing", "AAAA"))))
	f.Add([]byte(`<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">` + mdEntity("y", kd("", "AAAA")) + `</md:EntitiesDescriptor>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := Parse(b, ""); err == nil && r == nil {
			t.Fatal("nil result without an error")
		}
	})
}
