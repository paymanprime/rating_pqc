package aia

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/guard"
)

func caCert(t *testing.T, cn string) []byte {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tm := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tm, tm, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// pkcs7 builds a certs-only SignedData holding the certificates.
func pkcs7(t *testing.T, certs ...[]byte) []byte {
	var set []byte
	for _, c := range certs {
		set = append(set, c...)
	}
	sd, err := asn1.Marshal(struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		EncapContentInfo struct{ Type asn1.ObjectIdentifier }
		Certificates     asn1.RawValue
		SignerInfos      asn1.RawValue
	}{1, asn1.RawValue{Class: 0, Tag: 17, IsCompound: true}, struct{ Type asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}},
		asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: set}, asn1.RawValue{Class: 0, Tag: 17, IsCompound: true}})
	if err != nil {
		t.Fatal(err)
	}
	ci, err := asn1.Marshal(struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{oidSignedData, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sd}})
	if err != nil {
		t.Fatal(err)
	}
	return ci
}

func TestParse(t *testing.T) {
	a, b := caCert(t, "A"), caCert(t, "B")
	if got, err := Parse(a); err != nil || len(got) != 1 {
		t.Fatalf("DER: %d %v", len(got), err)
	}
	if got, err := Parse(pkcs7(t, a, b)); err != nil || len(got) != 2 || string(got[1]) != string(b) {
		t.Fatalf("PKCS#7: %d %v", len(got), err)
	}
	for _, bad := range [][]byte{nil, []byte("-----BEGIN CERTIFICATE-----"), pkcs7(t)} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte{0x30, 0x03, 0x06, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = Parse(b) })
}

func setup(t *testing.T, h http.HandlerFunc) (*Fetcher, string, *atomic.Int32) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); h(w, r) }))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	f := &Fetcher{
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		CheckName: func(string) error { return nil },
		CheckAddr: func(netip.Addr) error { return nil },
	}
	return f, "http://ca.example:" + u.Port(), &hits
}

func TestFetch(t *testing.T) {
	der := caCert(t, "Issuing")
	f, base, hits := setup(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ca.der":
			_, _ = w.Write(der)
		case "/ca.p7c":
			_, _ = w.Write(pkcs7(t, der))
		case "/moved":
			http.Redirect(w, r, "/ca.der", http.StatusFound)
		case "/big":
			_, _ = w.Write(make([]byte, MaxBytes+1))
		default:
			http.NotFound(w, r)
		}
	})
	ctx := context.Background()
	for _, p := range []string{"/ca.der", "/ca.p7c"} {
		got, err := f.Fetch(ctx, base+p)
		if err != nil || len(got) != 1 || string(got[0]) != string(der) {
			t.Errorf("%s: %d %v", p, len(got), err)
		}
	}
	n := hits.Load()
	if _, err := f.Fetch(ctx, base+"/ca.der"); err != nil || hits.Load() != n {
		t.Errorf("second fetch was not served from the cache")
	}
	for _, p := range []string{"/moved", "/big", "/missing"} {
		if _, err := f.Fetch(ctx, base+p); err == nil {
			t.Errorf("%s: want an error", p)
		}
	}
	for _, u := range []string{"ldap://ca.example/x", "ftp://ca.example/x", "http://user@ca.example/x", "http:///x"} {
		if _, err := f.Fetch(ctx, u); err == nil {
			t.Errorf("%s: want an error", u)
		}
	}
}

// TestGuard: a refused address or name is never contacted, whether it comes
// from DNS or is written into the URL.
func TestGuard(t *testing.T) {
	f, base, hits := setup(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("x")) })
	f.CheckAddr = func(a netip.Addr) error { return guard.Check(a) }
	if _, err := f.Fetch(context.Background(), base+"/a"); !errors.Is(err, guard.ErrRefused) {
		t.Errorf("loopback from DNS: %v", err)
	}
	port := strings.TrimPrefix(base, "http://ca.example:")
	if _, err := f.Fetch(context.Background(), "http://127.0.0.1:"+port+"/a"); !errors.Is(err, guard.ErrRefused) {
		t.Errorf("loopback literal: %v", err)
	}
	f.CheckName = func(string) error { return errors.New("opted out") }
	if _, err := f.Fetch(context.Background(), "http://other.example:"+port+"/a"); err == nil || !strings.Contains(err.Error(), "opted out") {
		t.Errorf("opted-out name: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests reached the server", hits.Load())
	}
}
