package ccadb

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

type node struct {
	name, parent, typ string
	key               crypto.Signer
	revoked           bool
	cert              *x509.Certificate
	der               []byte
}

var now = time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)

// hierarchy builds real certificates: two Chrome roots (P-384 and P-256), one
// root Chrome does not trust, and intermediates of each key type.
func hierarchy(t *testing.T) []*node {
	p256 := func() crypto.Signer { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }
	p384 := func() crypto.Signer { k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader); return k }
	rsa2048 := func() crypto.Signer { k, _ := rsa.GenerateKey(rand.Reader, 2048); return k }
	ns := []*node{
		{name: "GTS Root R4", typ: "Root Certificate", key: p384()},
		{name: "Amazon Root CA 3", typ: "Root Certificate", key: p256()},
		{name: "Untrusted Root", typ: "Root Certificate", key: p384()},
		{name: "WE1", parent: "GTS Root R4", typ: "Intermediate Certificate", key: p256()},
		{name: "R10", parent: "GTS Root R4", typ: "Intermediate Certificate", key: rsa2048()},
		{name: "E5", parent: "Amazon Root CA 3", typ: "Intermediate Certificate", key: p384()},
		{name: "Revoked P-256", parent: "GTS Root R4", typ: "Intermediate Certificate", key: p256(), revoked: true},
		{name: "Orphan P-256", parent: "Untrusted Root", typ: "Intermediate Certificate", key: p256()},
	}
	by := map[string]*node{}
	for i, n := range ns {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: n.name}, NotBefore: now.Add(-time.Hour),
			NotAfter: now.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		parent, signer := tmpl, n.key
		if p := by[n.parent]; p != nil {
			parent, signer = p.cert, p.key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, n.key.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		n.der = der
		n.cert, _ = x509.ParseCertificate(der)
		by[n.name] = n
	}
	return ns
}

func fp(der []byte) string { s := sha256.Sum256(der); return hex.EncodeToString(s[:]) }

func reports(ns []*node) (all, pems, chrome []byte) {
	var a, p, c bytes.Buffer
	wa, wp, wc := csv.NewWriter(&a), csv.NewWriter(&p), csv.NewWriter(&c)
	wa.Write([]string{"\ufeffCA Owner", "Certificate Name", "Certificate Record Type", "Revocation Status", "SHA-256 Fingerprint", "Parent SHA-256 Fingerprint", "Valid To (GMT)", "TLS Capable"})
	wp.Write([]string{"SHA-256 Fingerprint", "X.509 Certificate (PEM)"})
	wc.Write([]string{"Certificate Name", "SHA-256 Fingerprint"})
	by := map[string]*node{}
	for _, n := range ns {
		by[n.name] = n
	}
	for _, n := range ns {
		parent := ""
		if p := by[n.parent]; p != nil {
			parent = strings.ToUpper(fp(p.der))
		}
		rev := "Not Revoked"
		if n.revoked {
			rev = "Revoked"
		}
		wa.Write([]string{"Owner of " + n.name, n.name, n.typ, rev, strings.ToUpper(fp(n.der)), parent, n.cert.NotAfter.Format("2006.01.02"), "True"})
		wp.Write([]string{fp(n.der), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: n.der}))})
		if n.typ == "Root Certificate" && n.name != "Untrusted Root" {
			wc.Write([]string{n.name, fp(n.der)})
		}
	}
	wa.Flush()
	wp.Flush()
	wc.Flush()
	return a.Bytes(), p.Bytes(), c.Bytes()
}

func TestIndex(t *testing.T) {
	ns := hierarchy(t)
	all, pems, chrome := reports(ns)
	recs, err := ParseAllCerts(all)
	if err != nil {
		t.Fatal(err)
	}
	if r := ParentResolution(recs); r != 1 {
		t.Errorf("parent resolution %v", r)
	}
	certs, err := ParsePEMReport(pems)
	if err != nil {
		t.Fatal(err)
	}
	report, err := ParseFingerprintReport(chrome)
	if err != nil || len(report) != 2 {
		t.Fatalf("chrome report %v %d", err, len(report))
	}
	idx, noPEM := Build(recs, certs, report, now)
	if len(noPEM) != 0 || len(idx) != 7 { // the revoked one is dropped
		t.Fatalf("index %d entries, %d without PEM", len(idx), len(noPEM))
	}
	got := map[string]Entry{}
	for _, e := range idx {
		got[e.Name] = e
	}
	if e := got["WE1"]; !e.ChromeReachable || e.KeyClass != "ecdsa-p256" || e.Owner != "Owner of WE1" {
		t.Errorf("WE1 %+v", e)
	}
	if e := got["Orphan P-256"]; e.ChromeReachable {
		t.Error("an intermediate under an untrusted root is not Chrome-reachable")
	}
	if e := got["Amazon Root CA 3"]; !e.ChromeAnchor || e.KeyClass != "ecdsa-p256" {
		t.Errorf("Amazon %+v", e)
	}
	checks := CrossCheck(idx, report, report, report, 1, GoldenExamples())
	pass := map[string]bool{}
	for _, c := range checks {
		pass[c.Name] = c.Pass
	}
	if !pass["chrome anchors equal CCADB Chrome TLS report"] || pass["P-256 Chrome roots"] || !pass["golden: WE1 is ecdsa-p256"] ||
		!pass["golden: R10 is rsa-2048"] || pass["golden: YR2 is rsa-2048"] {
		t.Errorf("checks %+v", checks)
	}
}

func TestReportFailures(t *testing.T) {
	ns := hierarchy(t)
	all, pems, _ := reports(ns)
	// A PEM whose DER does not match its fingerprint is refused.
	bad := bytes.Replace(pems, []byte(fp(ns[0].der)), []byte(fp(ns[1].der)), 1)
	if _, err := ParsePEMReport(bad); err == nil || !strings.Contains(err.Error(), "does not equal") {
		t.Errorf("mismatch: %v", err)
	}
	// Missing columns and duplicate fingerprints are refused.
	if _, err := ParseAllCerts([]byte("CA Owner,Certificate Name\nx,y\n")); err == nil {
		t.Error("missing columns accepted")
	}
	lines := strings.SplitN(string(all), "\n", 3)
	dup := lines[0] + "\n" + lines[1] + "\n" + lines[1] + "\n"
	if _, err := ParseAllCerts([]byte(dup)); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate: %v", err)
	}
	// A cycle in parent pointers does not hang and is not reachable.
	recs := []Record{{SHA256: strings.Repeat("a", 64), ParentSHA256: strings.Repeat("b", 64), RecordType: "intermediate"},
		{SHA256: strings.Repeat("b", 64), ParentSHA256: strings.Repeat("a", 64), RecordType: "intermediate"}}
	if r := ParentResolution(recs); r != 1 {
		t.Error("resolution")
	}
	idx, _ := Build(recs, map[string]*x509.Certificate{}, map[string]bool{}, now)
	if len(idx) != 0 {
		t.Error("no PEMs, no entries")
	}
}
