package classify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

var (
	now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	d   = func(y int, m time.Month, dd int) time.Time { return time.Date(y, m, dd, 0, 0, 0, 0, time.UTC) }
	ser int64
)

type ca struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func genKey(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	switch kind {
	case "p256":
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return k
	case "p384":
		k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		return k
	case "rsa":
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		return k
	}
	t.Fatalf("key kind %q", kind)
	return nil
}

func ski(pub crypto.PublicKey) []byte {
	b, _ := x509.MarshalPKIXPublicKey(pub)
	h := crypto.SHA256.New()
	h.Write(b)
	return h.Sum(nil)[:20]
}

// issue signs tmpl (with public key pub) by parent; parent nil means self-signed by key.
func issue(t *testing.T, tmpl *x509.Certificate, pub crypto.PublicKey, parent *ca, key crypto.Signer) *x509.Certificate {
	t.Helper()
	ser++
	tmpl.SerialNumber = big.NewInt(ser)
	tmpl.SubjectKeyId = ski(pub)
	p, signer := tmpl, key
	if parent != nil {
		p, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func caTmpl(name string, nb, na time.Time) *x509.Certificate {
	return &x509.Certificate{Subject: pkix.Name{CommonName: name}, NotBefore: nb, NotAfter: na,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
}

func newRoot(t *testing.T, name, kind string) *ca {
	k := genKey(t, kind)
	return &ca{issue(t, caTmpl(name, d(2020, 1, 1), d(2040, 1, 1)), k.Public(), nil, k), k}
}

func newCA(t *testing.T, name, kind string, parent *ca, na time.Time) *ca {
	k := genKey(t, kind)
	return &ca{issue(t, caTmpl(name, d(2024, 1, 1), na), k.Public(), parent, nil), k}
}

// cross issues a second certificate for child's subject and key, signed by parent.
func cross(t *testing.T, child, parent *ca, na time.Time) *x509.Certificate {
	tm := caTmpl(child.cert.Subject.CommonName, d(2024, 1, 1), na)
	return issue(t, tm, child.key.Public(), parent, nil)
}

func leaf(t *testing.T, dns, kind string, parent *ca, na time.Time) *x509.Certificate {
	k := genKey(t, kind)
	tm := &x509.Certificate{Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns},
		NotBefore: d(2026, 11, 1), NotAfter: na, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	return issue(t, tm, k.Public(), parent, nil)
}

func anchors(cs ...*ca) []Anchor {
	var a []Anchor
	for _, c := range cs {
		a = append(a, Anchor{Cert: c.cert})
	}
	return a
}

type fixture struct {
	name  string
	in    Input
	want  Class
	basis string
}

func fixtures(t *testing.T) []fixture {
	r384, r256, rrsa := newRoot(t, "Root P-384", "p384"), newRoot(t, "Root P-256", "p256"), newRoot(t, "Root RSA", "rsa")
	all := anchors(r384, r256, rrsa)
	late, early := d(2027, 6, 1), d(2027, 3, 1)
	var fs []fixture
	add := func(name string, lf *x509.Certificate, pool []*x509.Certificate, anch []Anchor, dns string, want Class, basis string) {
		fs = append(fs, fixture{name, Input{Leaf: lf, Pool: pool, Anchors: anch, DNSName: dns, Now: now}, want, basis})
	}
	// F1, F2: P-256 issuing CA under a P-384 root; leaf outlives or precedes the cutoff.
	i256 := newCA(t, "Issuing P-256", "p256", r384, d(2030, 1, 1))
	add("F1 P-256 issuing CA, leaf outlives cutoff", leaf(t, "f1.test", "p256", i256, late), []*x509.Certificate{i256.cert}, all, "f1.test", 'B', "cutoff")
	add("F2 P-256 issuing CA, leaf expires before cutoff", leaf(t, "f2.test", "p256", i256, early), []*x509.Certificate{i256.cert}, all, "f2.test", 'C', "now")
	// F3, F4: clean P-384 and RSA chains.
	i384 := newCA(t, "Issuing P-384", "p384", r384, d(2030, 1, 1))
	add("F3 P-384 chain", leaf(t, "f3.test", "p384", i384, late), []*x509.Certificate{i384.cert}, all, "f3.test", 'A', "cutoff")
	irsa := newCA(t, "Issuing RSA", "rsa", rrsa, d(2030, 1, 1))
	add("F4 RSA chain", leaf(t, "f4.test", "rsa", irsa, late), []*x509.Certificate{irsa.cert}, all, "f4.test", 'A', "cutoff")
	// F5: P-256 root above a P-384 issuing CA: the root's key counts.
	i384u := newCA(t, "Issuing P-384 under P-256 root", "p384", r256, d(2030, 1, 1))
	add("F5 P-256 root", leaf(t, "f5.test", "p384", i384u, late), []*x509.Certificate{i384u.cert}, all, "f5.test", 'B', "cutoff")
	// F6, F7: P-256 upper intermediate, with and without an alternative path.
	u256 := newCA(t, "Upper P-256", "p256", r384, d(2030, 1, 1))
	i384b := newCA(t, "Issuing P-384 B", "p384", u256, d(2030, 1, 1))
	alt := cross(t, i384b, &ca{rrsa.cert, rrsa.key}, d(2030, 1, 1))
	lf6 := leaf(t, "f6.test", "p384", i384b, late)
	add("F6 P-256 upper CA with alternative path", lf6, []*x509.Certificate{i384b.cert, u256.cert, alt}, all, "f6.test", 'D', "cutoff")
	add("F7 P-256 upper CA only", leaf(t, "f7.test", "p384", i384b, late), []*x509.Certificate{i384b.cert, u256.cert}, all, "f7.test", 'B', "cutoff")
	// F8: private root. F9: expired leaf. F10: name mismatch.
	priv := newRoot(t, "Private root", "p384")
	ip := newCA(t, "Private issuing", "p384", priv, d(2030, 1, 1))
	add("F8 private root", leaf(t, "f8.test", "p384", ip, late), []*x509.Certificate{ip.cert, priv.cert}, all, "f8.test", 'E', "")
	k := genKey(t, "p384")
	exp := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "f9.test"}, DNSNames: []string{"f9.test"},
		NotBefore: d(2026, 1, 1), NotAfter: d(2026, 11, 1), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, k.Public(), i384, nil)
	add("F9 expired leaf", exp, []*x509.Certificate{i384.cert}, all, "f9.test", 'E', "")
	add("F10 name mismatch", leaf(t, "f10.test", "p384", i384, late), []*x509.Certificate{i384.cert}, all, "other.test", 'E', "")
	// F11: the only clean path expires before the cutoff; the leaf outlives it.
	i384c := newCA(t, "Issuing P-384 C", "p384", u256, d(2030, 1, 1))
	shortAlt := cross(t, i384c, &ca{rrsa.cert, rrsa.key}, d(2027, 2, 1))
	add("F11 clean path ends before cutoff", leaf(t, "f11.test", "p384", i384c, late), []*x509.Certificate{i384c.cert, u256.cert, shortAlt}, all, "f11.test", 'B', "cutoff")
	// F12: two CAs cross-certify each other; the enumerator must terminate.
	x := newCA(t, "Loop X", "p384", r384, d(2030, 1, 1))
	y := newCA(t, "Loop Y", "p384", r384, d(2030, 1, 1))
	xy, yx := cross(t, x, y, d(2030, 1, 1)), cross(t, y, x, d(2030, 1, 1))
	add("F12 cross-certification loop", leaf(t, "f12.test", "p384", x, late), []*x509.Certificate{x.cert, y.cert, xy, yx}, all, "f12.test", 'A', "cutoff")
	// F13: P-256 leaf key under a P-384 chain: the leaf is outside the rule.
	add("F13 P-256 leaf key only", leaf(t, "f13.test", "p256", i384, late), []*x509.Certificate{i384.cert}, all, "f13.test", 'A', "cutoff")
	// F14: a cross-certificate of the P-384 root, signed by the P-256 root, is served.
	// Chrome stops at the anchor's key, so the P-256 root above it does not count.
	xr := cross(t, r384, &ca{r256.cert, r256.key}, d(2030, 1, 1))
	add("F14 anchor key reached through a cross-certificate", leaf(t, "f14.test", "p384", i384, late), []*x509.Certificate{i384.cert, xr}, all, "f14.test", 'A', "cutoff")
	// F15: the anchor's constraint set refuses this leaf.
	con := []Anchor{{Cert: r384.cert, OK: func(*x509.Certificate, time.Time) bool { return false }}}
	add("F15 anchor constraint refuses", leaf(t, "f15.test", "p384", i384, late), []*x509.Certificate{i384.cert}, con, "f15.test", 'E', "")
	return fs
}

func TestFixtures(t *testing.T) {
	for _, f := range fixtures(t) {
		got := Classify(f.in, ChromeP256)
		if got.Class != f.want || (f.basis != "" && got.Basis != f.basis) {
			t.Errorf("%s: class %c basis %q, want %c %q (paths %d, valid now %d, at cutoff %d)",
				f.name, got.Class, got.Basis, f.want, f.basis, len(got.Paths), len(got.ValidNow), len(got.ValidAtCut))
		} else {
			t.Logf("ok  %-50s class %c basis %-6s paths %d", f.name, got.Class, got.Basis, len(got.Paths))
		}
	}
}

// TestDifferential checks that every chain Go's full verifier finds, once ended
// at the first anchor key, is among the enumerator's valid paths.
func TestDifferential(t *testing.T) {
	for _, f := range fixtures(t) {
		res := Classify(f.in, ChromeP256)
		roots, inter := x509.NewCertPool(), x509.NewCertPool()
		for _, a := range f.in.Anchors {
			roots.AddCert(a.Cert)
		}
		for _, c := range f.in.Pool {
			inter.AddCert(c)
		}
		chains, err := f.in.Leaf.Verify(x509.VerifyOptions{DNSName: f.in.DNSName, Roots: roots, Intermediates: inter,
			CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		if err != nil {
			continue
		}
		for _, ch := range chains {
			n := Normalise(ch, f.in.Anchors)
			hit := false
			for _, p := range res.ValidNow {
				if equal(p, n) {
					hit = true
				}
			}
			// Anchor constraints are ours alone, so Go may accept what F15 refuses.
			if !hit && f.name[:3] != "F15" {
				t.Errorf("%s: Go found a chain of length %d that the enumerator did not", f.name, len(ch))
			}
		}
	}
}

// TestPartition: exactly one class, and the time threshold behaves.
func TestPartitionAndThreshold(t *testing.T) {
	for _, f := range fixtures(t) {
		r := Classify(f.in, ChromeP256)
		if r.Class < 'A' || r.Class > 'E' {
			t.Fatalf("%s: class %q", f.name, r.Class)
		}
		if len(r.ValidNow) == 0 && r.Class != 'E' {
			t.Errorf("%s: no valid path but class %c", f.name, r.Class)
		}
		if r.Class == 'C' && !f.in.Leaf.NotAfter.Before(ChromeP256.Cutoff) {
			t.Errorf("%s: class C but leaf outlives cutoff", f.name)
		}
		if r.Class == 'B' && f.in.Leaf.NotAfter.Before(ChromeP256.Cutoff) {
			t.Errorf("%s: class B but leaf expires first", f.name)
		}
	}
}
