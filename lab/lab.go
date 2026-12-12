// Package lab builds the lab PKI and serves the twelve configurations of the
// plan's lab matrix (Stage 1 plan, "Lab", L1 to L12), one per name under a
// lab domain, chosen by SNI. The same code runs on the lab host, in the
// end-to-end test and in CI. Lab roots are anchors only for checks created by
// the lab command while the lab_rootstore flag is on; the public check never
// sees them.
package lab

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
)

// Case is one lab configuration and what the classifier must say about it.
type Case struct {
	ID           string // L1 to L12
	Host         string // the name probes send as SNI
	About        string
	Want         classify.Class
	WantFindings []string // must all be present
	NotFindings  []string // must all be absent
	Chain        []*x509.Certificate
	Key          crypto.Signer
	Curves       []tls.CurveID // nil: our server default, hybrid groups first
	MaxVersion   uint16        // 0: TLS 1.3
	Drop         *DropPolicy   // a filter in front of the server, or nil
}

// Expect is what the classifier must say about one lab case.
type Expect struct {
	ID       string
	Label    string // first label of the host name
	About    string
	Want     classify.Class
	Findings []string // must all be present
	Not      []string // must all be absent
}

// Matrix is the plan's lab matrix, L1 to L12.
var Matrix = []Expect{
	{"L1", "l1", "P-384 root, P-256 issuing CA; leaf outlives the cutoff", classify.ClassB, []string{"HYB"}, nil},
	{"L2", "l2", "As L1; leaf expires two weeks before the cutoff", classify.ClassC, []string{"HYB"}, nil},
	{"L3", "l3", "P-256 upper CA plus a cross-certificate from the RSA root", classify.ClassD, []string{"HYB"}, nil},
	{"L4", "l4", "P-256 root above a P-384 issuing CA", classify.ClassB, []string{"HYB"}, nil},
	{"L5", "l5", "P-384 chain", classify.ClassA, []string{"HYB"}, []string{"LEAF", "INC"}},
	{"L6", "l6", "RSA chain", classify.ClassA, []string{"HYB"}, nil},
	{"L7", "l7", "Private root, not in the store", classify.ClassE, nil, nil},
	{"L8", "l8", "Leaf expired a month ago", classify.ClassE, nil, nil},
	{"L9", "l9", "Leaf only; issuing CA at the leaf's issuer URL", classify.ClassA, []string{"INC"}, nil},
	{"L10", "l10", "X25519MLKEM768 offered", classify.ClassA, []string{"HYB"}, []string{"CLS"}},
	{"L11", "l11", "X25519 and P-256 only", classify.ClassA, []string{"CLS"}, []string{"HYB"}},
	{"L12", "l12", "TLS 1.2 only", classify.ClassA, []string{"T12"}, []string{"HYB"}},
	// Stage 2's chain configurations add three cases (Stage 2 plan, Appendix
	// "Lab configurations": 24, 31 and 27).
	{"L13", "l13", "P-256 upper intermediate, no alternative path", classify.ClassB, []string{"HYB"}, nil},
	{"L14", "l14", "P-256 leaf under a P-384 chain", classify.ClassA, []string{"LEAF"}, nil},
	// Lab configuration 19: a hybrid server behind a filter that drops hellos
	// larger than one segment (L16) or offering a post-quantum group (L17).
	// P1c is answered, so the chain is classified; the drop test's findings
	// are checked by the Stage 2 lab runner and the weekly drop test.
	{"L16", "l16", "Hybrid server behind a filter dropping hellos larger than one segment", classify.ClassA, nil, []string{"HYB"}},
	{"L17", "l17", "Hybrid server behind a filter dropping hellos offering a post-quantum group", classify.ClassA, nil, []string{"HYB"}},
}

func init() {
	if mldsaAvailable { // Go 1.27 and later: crypto/x509 and crypto/tls support ML-DSA
		Matrix = append(Matrix, Expect{"L15", "l15", "ML-DSA-65 leaf and intermediate under a private root", classify.ClassE, nil, nil})
	}
}

// Expected returns the expectation for a host under the lab domain.
func Expected(host, domain string) (Expect, bool) {
	for _, e := range Matrix {
		if strings.EqualFold(host, e.Label+"."+domain) {
			return e, true
		}
	}
	return Expect{}, false
}

// Check compares a classification with the expectation.
func (e Expect) Check(class classify.Class, findings []string) error {
	return Case{ID: e.ID, About: e.About, Want: e.Want, WantFindings: e.Findings, NotFindings: e.Not}.Check(class, findings)
}

// PKI is the lab's certificates.
type PKI struct {
	Domain  string
	Anchors []*x509.Certificate
	Cases   []Case
	// Files are served over HTTP at /<name>: issuer certificates for L9.
	Files map[string][]byte
}

type ca struct {
	cert *x509.Certificate
	key  crypto.Signer
}

var serial int64

func newKey(kind string) (crypto.Signer, error) {
	switch kind {
	case "p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "mldsa65":
		return newMLDSA65()
	}
	return nil, fmt.Errorf("lab: key kind %q", kind)
}

func ski(pub crypto.PublicKey) []byte {
	b, _ := x509.MarshalPKIXPublicKey(pub)
	h := sha256.Sum256(b)
	return h[:20]
}

func issue(tmpl *x509.Certificate, pub crypto.PublicKey, parent *ca, self crypto.Signer) (*x509.Certificate, error) {
	serial++
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano() + serial)
	tmpl.SubjectKeyId = ski(pub)
	p, signer := tmpl, self
	if parent != nil {
		p, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p, pub, signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func caTmpl(cn string, nb, na time.Time) *x509.Certificate {
	return &x509.Certificate{Subject: pkix.Name{CommonName: cn, Organization: []string{"PQR Lab"}}, NotBefore: nb, NotAfter: na,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
}

// New builds the lab PKI for names under domain. aiaBase is the URL prefix
// the L9 leaf names as its issuer URL (for example http://aia.lab.example).
// now anchors validity periods: the cutoff is fixed, so L2's leaf expires two
// weeks before it and L1's lives past it.
func New(domain, aiaBase string, now time.Time) (*PKI, error) {
	cut := classify.ChromeP256.Cutoff
	if !now.Before(cut.Add(-21 * 24 * time.Hour)) {
		return nil, errors.New("lab: the matrix needs a clock at least three weeks before the cutoff")
	}
	p := &PKI{Domain: domain, Files: map[string][]byte{}}
	start, far := now.AddDate(-1, 0, 0), now.AddDate(10, 0, 0)
	mk := func(cn, kind string, parent *ca, na time.Time) (*ca, error) {
		k, err := newKey(kind)
		if err != nil {
			return nil, err
		}
		var c *x509.Certificate
		if parent == nil {
			c, err = issue(caTmpl(cn, start, na), k.Public(), nil, k)
		} else {
			c, err = issue(caTmpl(cn, start, na), k.Public(), parent, nil)
		}
		return &ca{c, k}, err
	}
	cross := func(child, parent *ca, na time.Time) (*x509.Certificate, error) {
		return issue(caTmpl(child.cert.Subject.CommonName, start, na), child.key.Public(), parent, nil)
	}
	var errs []error
	must := func(c *ca, err error) *ca { errs = append(errs, err); return c }
	r384 := must(mk("PQR Lab Root P-384", "p384", nil, far))
	r256 := must(mk("PQR Lab Root P-256", "p256", nil, far))
	rrsa := must(mk("PQR Lab Root RSA", "rsa", nil, far))
	priv := must(mk("PQR Lab Private Root", "p384", nil, far))
	i256 := must(mk("PQR Lab Issuing P-256", "p256", r384, far))
	i384 := must(mk("PQR Lab Issuing P-384", "p384", r384, far))
	irsa := must(mk("PQR Lab Issuing RSA", "rsa", rrsa, far))
	i384u := must(mk("PQR Lab Issuing P-384 under P-256 root", "p384", r256, far))
	u256 := must(mk("PQR Lab Upper P-256", "p256", r384, far))
	i384d := must(mk("PQR Lab Issuing P-384 D", "p384", u256, far))
	ipriv := must(mk("PQR Lab Private Issuing", "p384", priv, far))
	var imldsa, rmldsa *ca
	if mldsaAvailable {
		rmldsa = must(mk("PQR Lab Private Root ML-DSA-65", "mldsa65", nil, far))
		imldsa = must(mk("PQR Lab Issuing ML-DSA-65", "mldsa65", rmldsa, far))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	alt, err := cross(i384d, rrsa, far)
	if err != nil {
		return nil, err
	}
	p.Anchors = []*x509.Certificate{r384.cert, r256.cert, rrsa.cert}
	p.Files["l9-issuing.der"] = i384.cert.Raw

	leafAfter := now.AddDate(0, 6, 0) // outlives the cutoff
	if !leafAfter.After(cut) {
		leafAfter = cut.AddDate(0, 3, 0)
	}
	type spec struct {
		id, label, about string
		issuer           *ca
		leafKey          string
		notAfter         time.Time
		notBefore        time.Time
		extra            []*x509.Certificate
		aia              bool
		want             classify.Class
		findings, not    []string
		curves           []tls.CurveID
		maxVersion       uint16
	}
	specs := []spec{
		{"L1", "l1", "P-384 root, P-256 issuing CA; leaf outlives the cutoff", i256, "p384", leafAfter, now, nil, false, classify.ClassB, []string{"HYB"}, nil, nil, 0},
		{"L2", "l2", "As L1; leaf expires two weeks before the cutoff", i256, "p384", cut.Add(-14 * 24 * time.Hour), now, nil, false, classify.ClassC, []string{"HYB"}, nil, nil, 0},
		{"L3", "l3", "P-256 upper CA plus a cross-certificate from the RSA root", i384d, "p384", leafAfter, now, []*x509.Certificate{u256.cert, alt}, false, classify.ClassD, []string{"HYB"}, nil, nil, 0},
		{"L4", "l4", "P-256 root above a P-384 issuing CA", i384u, "p384", leafAfter, now, nil, false, classify.ClassB, []string{"HYB"}, nil, nil, 0},
		{"L5", "l5", "P-384 chain", i384, "p384", leafAfter, now, nil, false, classify.ClassA, []string{"HYB"}, []string{"LEAF", "INC"}, nil, 0},
		{"L6", "l6", "RSA chain", irsa, "rsa", leafAfter, now, nil, false, classify.ClassA, []string{"HYB"}, nil, nil, 0},
		{"L7", "l7", "Private root, not in the store", ipriv, "p384", leafAfter, now, []*x509.Certificate{priv.cert}, false, classify.ClassE, nil, nil, nil, 0},
		{"L8", "l8", "Leaf expired a month ago", i384, "p384", now.AddDate(0, -1, 0), now.AddDate(0, -4, 0), nil, false, classify.ClassE, nil, nil, nil, 0},
		{"L9", "l9", "Leaf only; issuing CA at the leaf's issuer URL", i384, "p384", leafAfter, now, nil, true, classify.ClassA, []string{"INC"}, nil, nil, 0},
		{"L10", "l10", "X25519MLKEM768 offered", i384, "p384", leafAfter, now, nil, false, classify.ClassA, []string{"HYB"}, []string{"CLS"}, []tls.CurveID{tlsconfig.X25519MLKEM768, tlsconfig.X25519}, 0},
		{"L11", "l11", "X25519 and P-256 only", i384, "p384", leafAfter, now, nil, false, classify.ClassA, []string{"CLS"}, []string{"HYB"}, []tls.CurveID{tlsconfig.X25519, tlsconfig.P256}, 0},
		{"L12", "l12", "TLS 1.2 only", i384, "p384", leafAfter, now, nil, false, classify.ClassA, []string{"T12"}, []string{"HYB"}, nil, tls.VersionTLS12},
		{"L13", "l13", "", i384d, "p384", leafAfter, now, []*x509.Certificate{u256.cert}, false, 0, nil, nil, nil, 0},
		{"L14", "l14", "", i384, "p256", leafAfter, now, nil, false, 0, nil, nil, nil, 0},
		{"L16", "l16", "", i384, "p384", leafAfter, now, nil, false, 0, nil, nil, []tls.CurveID{tlsconfig.X25519MLKEM768, tlsconfig.X25519}, 0},
		{"L17", "l17", "", i384, "p384", leafAfter, now, nil, false, 0, nil, nil, []tls.CurveID{tlsconfig.X25519MLKEM768, tlsconfig.X25519}, 0},
	}
	if mldsaAvailable {
		specs = append(specs, spec{"L15", "l15", "", imldsa, "mldsa65", leafAfter, now, []*x509.Certificate{rmldsa.cert}, false, 0, nil, nil, nil, 0})
	}
	if len(specs) != len(Matrix) {
		return nil, fmt.Errorf("lab: %d cases for a matrix of %d", len(specs), len(Matrix))
	}
	for i, s := range specs {
		m := Matrix[i]
		if m.ID != s.id {
			return nil, fmt.Errorf("lab: matrix out of order at %s", s.id)
		}
		s.about, s.want, s.findings, s.not = m.About, m.Want, m.Findings, m.Not
		k, err := newKey(s.leafKey)
		if err != nil {
			return nil, err
		}
		host := s.label + "." + domain
		nb := s.notBefore.AddDate(0, 0, -1)
		tm := &x509.Certificate{Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: nb, NotAfter: s.notAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if s.leafKey == "rsa" {
			tm.KeyUsage |= x509.KeyUsageKeyEncipherment
		}
		if s.aia {
			tm.IssuingCertificateURL = []string{strings.TrimSuffix(aiaBase, "/") + "/l9-issuing.der"}
		}
		lf, err := issue(tm, k.Public(), s.issuer, nil)
		if err != nil {
			return nil, err
		}
		chain := []*x509.Certificate{lf}
		if !s.aia {
			chain = append(chain, s.issuer.cert)
		}
		chain = append(chain, s.extra...)
		p.Cases = append(p.Cases, Case{ID: s.id, Host: host, About: s.about, Want: s.want, WantFindings: s.findings, NotFindings: s.not,
			Chain: chain, Key: k, Curves: s.curves, MaxVersion: s.maxVersion, Drop: dropFor(s.id)})
	}
	return p, nil
}

// Case returns the case served at a name.
func (p *PKI) Case(host string) (Case, bool) {
	for _, c := range p.Cases {
		if strings.EqualFold(c.Host, host) {
			return c, true
		}
	}
	return Case{}, false
}

// TLSConfig serves each case by SNI with its own groups and versions.
func (p *PKI) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			c, ok := p.Case(hi.ServerName)
			if !ok {
				return nil, fmt.Errorf("lab: no case for %q", hi.ServerName)
			}
			var raw [][]byte
			for _, x := range c.Chain {
				raw = append(raw, x.Raw)
			}
			cert := &tls.Certificate{Certificate: raw, PrivateKey: c.Key, Leaf: c.Chain[0]}
			cfg := tlsconfig.ServerConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil })
			if c.Curves != nil {
				cfg.CurvePreferences = c.Curves
			}
			if c.MaxVersion != 0 {
				cfg.MaxVersion = c.MaxVersion
			}
			return cfg, nil
		},
	}
}

// AIAHandler serves the lab's issuer files.
func (p *PKI) AIAHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := p.Files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/pkix-cert")
		_, _ = w.Write(b)
	})
}

// AnchorsPEM encodes the lab roots, as the lab command publishes them.
func (p *PKI) AnchorsPEM() []byte {
	var out []byte
	for _, c := range p.Anchors {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// ParseAnchors decodes AnchorsPEM's output.
func ParseAnchors(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("lab: no anchors")
	}
	return out, nil
}

// Check compares a classification with the case's expectation.
func (c Case) Check(class classify.Class, findings []string) error {
	if class != c.Want {
		return fmt.Errorf("%s (%s): class %s, want %s", c.ID, c.About, class, c.Want)
	}
	has := map[string]bool{}
	for _, f := range findings {
		has[f] = true
	}
	for _, f := range c.WantFindings {
		if !has[f] {
			return fmt.Errorf("%s (%s): finding %s missing from %v", c.ID, c.About, f, findings)
		}
	}
	for _, f := range c.NotFindings {
		if has[f] {
			return fmt.Errorf("%s (%s): finding %s present in %v", c.ID, c.About, f, findings)
		}
	}
	return nil
}

func tlsCurve(v uint16) tls.CurveID { return tls.CurveID(v) }
