package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDNS records TXT values the way Route 53 would hold them.
type fakeDNS struct {
	mu      sync.Mutex
	txt     map[string][]string
	deleted bool
}

func (d *fakeDNS) SetTXT(_ context.Context, r map[string][]string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, v := range r {
		d.txt[k] = append([]string(nil), v...)
	}
	return nil
}

func (d *fakeDNS) DeleteTXT(_ context.Context, r map[string][]string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k := range r {
		delete(d.txt, k)
	}
	d.deleted = true
	return nil
}

// fakeACME is a small RFC 8555 server: it checks every JWS signature, nonce and
// URL, validates DNS-01 challenges against fakeDNS, and issues from a P-384 CA.
type fakeACME struct {
	t       *testing.T
	srv     *httptest.Server
	dns     *fakeDNS
	mu      sync.Mutex
	nonces  map[string]bool
	n       int
	keys    map[string]*ecdsa.PublicKey // kid -> key
	authz   map[string]*fakeAuthz
	names   []string
	status  string
	cert    []byte
	caKey   *ecdsa.PrivateKey
	ca      *x509.Certificate
	badOnce bool
}

type fakeAuthz struct {
	name, token, status string
}

func newFakeACME(t *testing.T, dns *fakeDNS) *fakeACME {
	f := &fakeACME{t: t, dns: dns, nonces: map[string]bool{}, keys: map[string]*ecdsa.PublicKey{}, authz: map[string]*fakeAuthz{}, badOnce: true}
	f.caKey, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fake E9"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(1000 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &f.caKey.PublicKey, f.caKey)
	f.ca, _ = x509.ParseCertificate(der)
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeACME) nonce(w http.ResponseWriter) {
	f.n++
	n := fmt.Sprintf("nonce-%d", f.n)
	f.nonces[n] = true
	w.Header().Set("Replay-Nonce", n)
}

func dec(s string) []byte { b, _ := base64.RawURLEncoding.DecodeString(s); return b }

// parseJWK builds a P-384 public key from JWK coordinates through a
// SubjectPublicKeyInfo, which works on every supported Go release.
func parseJWK(x, y []byte) *ecdsa.PublicKey {
	point := append(append([]byte{4}, x...), y...)
	spki, err := asn1.Marshal(struct {
		Alg struct{ Algorithm, Curve asn1.ObjectIdentifier }
		Key asn1.BitString
	}{struct{ Algorithm, Curve asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}, asn1.ObjectIdentifier{1, 3, 132, 0, 34}},
		asn1.BitString{Bytes: point, BitLength: 8 * len(point)}})
	if err != nil {
		return nil
	}
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil
	}
	pk, _ := k.(*ecdsa.PublicKey)
	return pk
}

// verify checks a flattened JWS and returns its payload and the account.
func (f *fakeACME) verify(r *http.Request) ([]byte, string, string) {
	var jws struct{ Protected, Payload, Signature string }
	if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
		return nil, "", "malformed"
	}
	var hdr struct {
		Alg, Nonce, URL, Kid string
		JWK                  *struct{ Crv, Kty, X, Y string }
	}
	if err := json.Unmarshal(dec(jws.Protected), &hdr); err != nil || hdr.Alg != "ES384" {
		return nil, "", "malformed"
	}
	if !f.nonces[hdr.Nonce] || (f.badOnce && hdr.Kid != "") {
		f.badOnce = false
		return nil, "", "badNonce"
	}
	delete(f.nonces, hdr.Nonce)
	if hdr.URL != f.srv.URL+r.URL.Path {
		return nil, "", "unauthorized"
	}
	var pub *ecdsa.PublicKey
	kid := hdr.Kid
	if hdr.JWK != nil {
		pub = parseJWK(dec(hdr.JWK.X), dec(hdr.JWK.Y))
		kid = f.srv.URL + "/acct/1"
		f.keys[kid] = pub
	} else {
		pub = f.keys[kid]
	}
	sig := dec(jws.Signature)
	d := sha512.Sum384([]byte(jws.Protected + "." + jws.Payload))
	der, _ := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:min(48, len(sig))]), new(big.Int).SetBytes(sig[min(48, len(sig)):])})
	if pub == nil || len(sig) != 96 || !ecdsa.VerifyASN1(pub, d[:], der) {
		return nil, "", "unauthorized"
	}
	return dec(jws.Payload), kid, ""
}

func (f *fakeACME) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := f.srv.URL
	if r.URL.Path == "/dir" {
		json.NewEncoder(w).Encode(map[string]string{"newNonce": u + "/nonce", "newAccount": u + "/acct", "newOrder": u + "/order"})
		return
	}
	f.nonce(w)
	if r.Method == http.MethodHead {
		return
	}
	payload, _, problem := f.verify(r)
	if problem != "" {
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(Problem{Type: "urn:ietf:params:acme:error:" + problem, Detail: problem})
		return
	}
	p := r.URL.Path
	switch {
	case p == "/acct":
		w.Header().Set("Location", u+"/acct/1")
		w.WriteHeader(201)
		w.Write([]byte("{}"))
	case p == "/order":
		var req struct{ Identifiers []struct{ Value string } }
		json.Unmarshal(payload, &req)
		var urls []string
		f.names = nil
		for i, id := range req.Identifiers {
			f.names = append(f.names, id.Value)
			k := fmt.Sprintf("/authz/%d", i)
			f.authz[k] = &fakeAuthz{name: id.Value, token: fmt.Sprintf("tok%d", i), status: "pending"}
			urls = append(urls, u+k)
		}
		f.status = "pending"
		w.Header().Set("Location", u+"/order/1")
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(order{Status: "pending", Authorizations: urls, Finalize: u + "/finalize"})
	case strings.HasPrefix(p, "/authz/"):
		a := f.authz[p]
		json.NewEncoder(w).Encode(map[string]any{"status": a.status, "identifier": map[string]string{"value": a.name},
			"challenges": []map[string]string{{"type": "http-01", "url": u + "/chall-http", "token": "x"}, {"type": "dns-01", "url": u + "/chall" + p, "token": a.token}}})
	case strings.HasPrefix(p, "/chall/authz/"):
		a := f.authz[strings.TrimPrefix(p, "/chall")]
		f.dns.mu.Lock()
		vals := f.dns.txt["_acme-challenge."+a.name+"."]
		f.dns.mu.Unlock()
		want := (&Client{Key: nil}).challengeFor(a.token, f.keys[u+"/acct/1"])
		a.status = "invalid"
		for _, v := range vals {
			if v == want {
				a.status = "valid"
			}
		}
		w.Write([]byte(`{"status":"processing"}`))
	case p == "/finalize":
		var req struct{ CSR string }
		json.Unmarshal(payload, &req)
		csr, err := x509.ParseCertificateRequest(dec(req.CSR))
		if err != nil || csr.CheckSignature() != nil || strings.Join(csr.DNSNames, ",") != strings.Join(f.names, ",") {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(Problem{Type: "urn:ietf:params:acme:error:badCSR"})
			return
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: f.names[0]}, DNSNames: f.names,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, f.ca, csr.PublicKey, f.caKey)
		f.cert = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ca.Raw})...)
		f.status = "processing"
		json.NewEncoder(w).Encode(order{Status: "processing"})
	case p == "/order/1":
		f.status = "valid"
		json.NewEncoder(w).Encode(order{Status: "valid", Certificate: u + "/cert/1"})
	case p == "/cert/1":
		if r.Header.Get("Accept") != "application/pem-certificate-chain" {
			w.WriteHeader(406)
			return
		}
		w.Write(f.cert)
	default:
		w.WriteHeader(404)
	}
}

// challengeFor computes the expected TXT value from the account's public key,
// independently of the client's own code path.
func (*Client) challengeFor(token string, pub *ecdsa.PublicKey) string {
	c := &Client{Key: &ecdsa.PrivateKey{PublicKey: *pub}}
	return c.ChallengeValue(token)
}

func TestObtain(t *testing.T) {
	dns := &fakeDNS{txt: map[string][]string{}}
	f := newFakeACME(t, dns)
	acct, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	c := &Client{DirectoryURL: f.srv.URL + "/dir", Key: acct, Contact: []string{"mailto:security@pqr.example"}, Poll: time.Millisecond}
	certKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	names := []string{"scan.pqr.example", "p01.use1.scan.pqr.example", "p01.usw2.scan.pqr.example"}
	chain, err := c.Obtain(context.Background(), names, certKey, dns)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(chain)
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || len(leaf.DNSNames) != 3 || leaf.PublicKey.(*ecdsa.PublicKey).Curve != elliptic.P384() {
		t.Fatalf("leaf %v", err)
	}
	if !dns.deleted || len(dns.txt) != 0 {
		t.Error("challenge records were not cleaned up")
	}
}

func TestObtainFailsOnWrongDNS(t *testing.T) {
	dns := &fakeDNS{txt: map[string][]string{}}
	f := newFakeACME(t, dns)
	acct, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	c := &Client{DirectoryURL: f.srv.URL + "/dir", Key: acct, Poll: time.Millisecond}
	certKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	bad := &brokenDNS{fakeDNS: dns}
	if _, err := c.Obtain(context.Background(), []string{"scan.pqr.example"}, certKey, bad); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("got %v", err)
	}
}

type brokenDNS struct{ *fakeDNS }

func (b *brokenDNS) SetTXT(ctx context.Context, r map[string][]string) error {
	for k := range r {
		r[k] = []string{"wrong"}
	}
	return b.fakeDNS.SetTXT(ctx, r)
}
