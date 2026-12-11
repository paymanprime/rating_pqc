package classify

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/pki/rootstore"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
)

// sctList encodes a TLS SignedCertificateTimestampList with one SCT per time.
func sctList(ts ...time.Time) []byte {
	var body []byte
	for _, t := range ts {
		sct := make([]byte, 1+32+8)
		binary.BigEndian.PutUint64(sct[33:], uint64(t.UnixMilli()))
		sct = append(sct, 0, 0, 4, 3, 0, 2, 0xAB, 0xCD) // no extensions; SHA-256/ECDSA; 2-byte signature
		body = binary.BigEndian.AppendUint16(body, uint16(len(sct)))
		body = append(body, sct...)
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(body))), body...)
}

func leafWithSCTs(t *testing.T, dns string, parent *ca, ts ...time.Time) *x509.Certificate {
	k := genKey(t, "p384")
	v, err := asn1.Marshal(sctList(ts...))
	if err != nil {
		t.Fatal(err)
	}
	tm := &x509.Certificate{Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns},
		NotBefore: d(2026, 11, 1), NotAfter: d(2027, 6, 1), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{{Id: oidSCTList, Value: v}}}
	return issue(t, tm, k.Public(), parent, nil)
}

func i64(v int64) *int64 { return &v }

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"164", "121", 1}, {"164", "164", 0}, {"164", "164.0", 0}, {"164", "164.0.7000", -1}, {"164", "165", -1}, {"121.0.6167.160", "121", 1}} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestParseSCTList(t *testing.T) {
	when := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	ts, err := ParseSCTList(sctList(when, when.Add(time.Hour)))
	if err != nil || len(ts) != 2 || !ts[0].Equal(when) {
		t.Fatalf("got %v %v", ts, err)
	}
	for _, bad := range [][]byte{nil, {0}, {0, 5, 0, 1}, {0, 3, 0, 9, 1}} {
		if _, err := ParseSCTList(bad); err == nil {
			t.Errorf("%x: want an error", bad)
		}
	}
}

func TestConstraintSets(t *testing.T) {
	root := newRoot(t, "Constrained root", "p384")
	ica := newCA(t, "Constrained issuing", "p384", root, d(2030, 1, 1))
	sctTime := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	lf := leafWithSCTs(t, "c.test", ica, sctTime)
	bare := leaf(t, "c.test", "p384", ica, d(2027, 6, 1))

	if ts := LeafSCTs(lf, nil); len(ts) != 1 || !ts[0].Equal(sctTime) {
		t.Fatalf("embedded SCTs: %v", ts)
	}
	cases := []struct {
		name string
		set  rootstore.ConstraintSet
		leaf *x509.Certificate
		tls  []time.Time
		want bool
	}{
		{"sct not after, satisfied", rootstore.ConstraintSet{SCTNotAfterSec: i64(sctTime.Unix())}, lf, nil, true},
		{"sct not after, too late", rootstore.ConstraintSet{SCTNotAfterSec: i64(sctTime.Unix() - 1)}, lf, nil, false},
		{"sct not after, no SCT", rootstore.ConstraintSet{SCTNotAfterSec: i64(sctTime.Unix())}, bare, nil, false},
		{"sct not after, SCT from TLS", rootstore.ConstraintSet{SCTNotAfterSec: i64(sctTime.Unix())}, bare, []time.Time{sctTime}, true},
		{"sct all after, satisfied", rootstore.ConstraintSet{SCTAllAfterSec: i64(sctTime.Unix() - 1)}, lf, nil, true},
		{"sct all after, one too early", rootstore.ConstraintSet{SCTAllAfterSec: i64(sctTime.Unix() - 1)}, lf, []time.Time{sctTime.Add(-time.Hour)}, false},
		{"min version 121", rootstore.ConstraintSet{MinVersion: "121"}, bare, nil, true},
		{"min version 170", rootstore.ConstraintSet{MinVersion: "170"}, bare, nil, false},
		{"max version 165", rootstore.ConstraintSet{MaxVersionExclusive: "165"}, bare, nil, true},
		{"max version 164", rootstore.ConstraintSet{MaxVersionExclusive: "164"}, bare, nil, false},
		{"permitted dns, inside", rootstore.ConstraintSet{PermittedDNSNames: []string{"test"}}, bare, nil, true},
		{"permitted dns, subdomains only", rootstore.ConstraintSet{PermittedDNSNames: []string{".c.test"}}, bare, nil, false},
		{"permitted dns, outside", rootstore.ConstraintSet{PermittedDNSNames: []string{"example.com"}}, bare, nil, false},
		{"validity starts not after", rootstore.ConstraintSet{ValidityStartsNotAfterSec: i64(d(2026, 11, 1).Unix())}, bare, nil, true},
		{"validity starts after", rootstore.ConstraintSet{ValidityStartsAfterSec: i64(d(2026, 11, 1).Unix())}, bare, nil, false},
		{"serial bounds ignored for classical anchors", rootstore.ConstraintSet{SerialNotAfter: new(uint64)}, bare, nil, true},
	}
	for _, c := range cases {
		scts := LeafSCTs(c.leaf, c.tls)
		if got := Satisfies(c.set, c.leaf, scts, ChromeP256.BrowserVersion); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	// Any one satisfied set is enough; through Classify, a refusing set makes E.
	sets := []rootstore.ConstraintSet{{MinVersion: "170"}, {MaxVersionExclusive: "165"}}
	if !SatisfiesAny(sets, bare, nil, "164") {
		t.Error("second set satisfied, want trusted")
	}
	in := Input{Leaf: bare, Pool: []*x509.Certificate{ica.cert}, DNSName: "c.test", Now: now,
		Anchors: []Anchor{{Cert: root.cert, Constraints: []rootstore.ConstraintSet{{MinVersion: "170"}}, EnforceExpiry: true}}}
	r := Classify(in, ChromeP256)
	if r.Class != ClassE || r.Reason != ReasonConstraint {
		t.Errorf("refusing constraint: class %s reason %q", r.Class, r.Reason)
	}
	in.Anchors[0].Constraints = sets
	if r := Classify(in, ChromeP256); r.Class != ClassA {
		t.Errorf("satisfied constraint: class %s", r.Class)
	}
}

func TestEReasons(t *testing.T) {
	want := map[string]EReason{"F8": ReasonUntrusted, "F9": ReasonExpired, "F10": ReasonNameMismatch, "F15": ReasonConstraint}
	for _, f := range fixtures(t) {
		w, ok := want[f.name[:strings.Index(f.name, " ")]]
		if !ok {
			continue
		}
		r := Classify(f.in, ChromeP256)
		if r.Reason != w {
			t.Errorf("%s: reason %q (%s), want %q", f.name, r.Reason, r.Detail, w)
		}
		if !strings.Contains(Wording(r.Class, r.Reason), string(w)) {
			t.Errorf("%s: wording does not give the reason", f.name)
		}
	}
}

// TestFetchedIssuer is lab case L9: the server sends only its leaf; the
// issuing CA comes from the leaf's issuer URL. Class A, finding INC.
func TestFetchedIssuer(t *testing.T) {
	root := newRoot(t, "Root", "p384")
	ica := newCA(t, "Issuing", "p384", root, d(2030, 1, 1))
	k := genKey(t, "p384")
	lf := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "l9.test"}, DNSNames: []string{"l9.test"},
		NotBefore: d(2026, 11, 1), NotAfter: d(2027, 6, 1), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IssuingCertificateURL: []string{"ldap://ignored.test/ca", "http://ca.test/issuing.der"}}, k.Public(), ica, nil)
	in := Input{Leaf: lf, Anchors: anchors(root), DNSName: "l9.test", Now: now}
	r := Classify(in, ChromeP256)
	if r.Class != ClassE || r.Reason != ReasonIncomplete {
		t.Fatalf("served only: class %s reason %q", r.Class, r.Reason)
	}
	if u := FetchURLs(lf, nil, in.Anchors); len(u) != 1 || u[0] != "http://ca.test/issuing.der" {
		t.Fatalf("fetch URLs %v", u)
	}
	in.Fetched = []*x509.Certificate{ica.cert}
	r = Classify(in, ChromeP256)
	if r.Class != ClassA || !r.UsedFetched {
		t.Fatalf("with fetched issuer: class %s used fetched %v", r.Class, r.UsedFetched)
	}
	// A fetched certificate is ignored when the served chain already has a valid path.
	in.Pool = []*x509.Certificate{ica.cert}
	if r := Classify(in, ChromeP256); r.UsedFetched {
		t.Error("fetched certificate used although the served chain is valid")
	}
}

func TestReview(t *testing.T) {
	root := newRoot(t, "Root", "p384")
	parent := root
	var pool []*x509.Certificate
	for i := 0; i < MaxDepth; i++ { // a path of MaxDepth+1 certificates plus the anchor
		parent = newCA(t, "Deep "+string(rune('A'+i)), "p384", parent, d(2030, 1, 1))
		pool = append(pool, parent.cert)
	}
	r := Classify(Input{Leaf: leaf(t, "deep.test", "p384", parent, d(2027, 6, 1)), Pool: pool, Anchors: anchors(root), DNSName: "deep.test", Now: now}, ChromeP256)
	if !r.Review || !r.Truncated {
		t.Errorf("deep chain: review %v truncated %v", r.Review, r.Truncated)
	}

	// An anchor that expires before the cutoff, without enforce_anchor_expiry.
	k := genKey(t, "p384")
	old := &ca{issue(t, caTmpl("Old root", d(2010, 1, 1), d(2027, 1, 1)), k.Public(), nil, k), k}
	ica := newCA(t, "Issuing under old root", "p384", old, d(2026, 12, 31))
	in := Input{Leaf: leaf(t, "old.test", "p384", ica, d(2026, 12, 30)), Pool: []*x509.Certificate{ica.cert},
		Anchors: []Anchor{{Cert: old.cert}}, DNSName: "old.test", Now: now}
	if r := Classify(in, ChromeP256); !r.Review {
		t.Error("anchor expiring before the cutoff without enforce_anchor_expiry: want review")
	}
	in.Anchors[0].EnforceExpiry = true
	if r := Classify(in, ChromeP256); r.Review || r.Class != ClassA {
		t.Errorf("with enforce_anchor_expiry: review %v class %s", r.Review, r.Class)
	}
}

func TestCleanDrops(t *testing.T) {
	for _, f := range fixtures(t) {
		r := Classify(f.in, ChromeP256)
		wantDrop := strings.HasPrefix(f.name, "F11")
		if r.CleanDrops != wantDrop {
			t.Errorf("%s: CleanDrops %v, want %v", f.name, r.CleanDrops, wantDrop)
		}
	}
}

// --------------------------------------------------------------- endpoints

type pki struct {
	root, i384, i256 *ca
	anchors          []Anchor
}

func newPKI(t *testing.T) pki {
	root := newRoot(t, "Root P-384", "p384")
	return pki{root, newCA(t, "Issuing P-384", "p384", root, d(2030, 1, 1)), newCA(t, "Issuing P-256", "p256", root, d(2030, 1, 1)), anchors(root)}
}

func ok(probe, region, addr string, curve tls.CurveID, chain ...*x509.Certificate) Observation {
	return Observation{Probe: probe, Region: region, Addr: netip.MustParseAddr(addr), Outcome: "ok",
		Version: tls.VersionTLS13, CurveID: uint16(curve), Chain: chain}
}

func fail(probe, region, outcome string) Observation {
	return Observation{Probe: probe, Region: region, Addr: netip.MustParseAddr("192.0.2.10"), Outcome: outcome}
}

func codes(fs []Finding) string {
	var s []string
	for _, f := range fs {
		s = append(s, f.Code)
	}
	return strings.Join(s, ",")
}

func TestEndpointFindings(t *testing.T) {
	p := newPKI(t)
	clean := leaf(t, "e.test", "p384", p.i384, d(2027, 6, 1))
	bad := leaf(t, "e.test", "p384", p.i256, d(2027, 6, 1))
	leaf256 := leaf(t, "e.test", "p256", p.i384, d(2027, 6, 1))
	addr := "198.51.100.7"
	base := EndpointInput{Host: "e.test", Now: now, Anchors: p.anchors}
	in := func(obs ...Observation) EndpointInput { b := base; b.Obs = obs; return b }

	cases := []struct {
		name  string
		in    EndpointInput
		class Class
		codes string
	}{
		{"hybrid and CNSA", in(ok("P1a", "eu", addr, tlsconfig.X25519MLKEM768, clean, p.i384.cert), ok("P1b", "eu", addr, tlsconfig.SecP384r1MLKEM1024, clean, p.i384.cert), ok("P1c", "eu", addr, tlsconfig.X25519, clean, p.i384.cert)), ClassA, "HYB,CNSA"},
		{"classical only", in(ok("P1a", "eu", addr, tlsconfig.X25519, clean, p.i384.cert), fail("P1b", "eu", "tls_alert:40"), ok("P1c", "eu", addr, tlsconfig.X25519, clean, p.i384.cert)), ClassA, "CLS"},
		{"post-quantum hello failed from both regions", in(fail("P1a", "eu", "reset"), fail("P1a", "us", "reset"), fail("P1b", "eu", "reset"), ok("P1c", "eu", addr, tlsconfig.X25519, clean, p.i384.cert)), ClassA, "PQF"},
		{"post-quantum hello failed in one region only", in(fail("P1a", "eu", "connect_timeout"), ok("P1c", "eu", addr, tlsconfig.X25519, clean, p.i384.cert)), ClassA, ""},
		{"HRR and TLS 1.2", in(func() Observation {
			o := ok("P1a", "eu", addr, tlsconfig.P256, clean, p.i384.cert)
			o.HRR = true
			return o
		}(), func() Observation {
			o := ok("P1c", "eu", addr, tlsconfig.X25519, clean, p.i384.cert)
			o.Version = tls.VersionTLS12
			return o
		}()), ClassA, "CLS,HRR"},
		{"TLS 1.2 only", in(func() Observation {
			o := ok("P1a", "eu", addr, tlsconfig.X25519, clean, p.i384.cert)
			o.Version = tls.VersionTLS12
			return o
		}()), ClassA, "CLS,T12"},
		{"P-256 leaf key", in(ok("P1a", "eu", addr, tlsconfig.X25519MLKEM768, leaf256, p.i384.cert)), ClassA, "HYB,LEAF"},
		{"unused certificate served", in(ok("P1a", "eu", addr, tlsconfig.X25519MLKEM768, clean, p.i384.cert, p.i256.cert)), ClassA, "HYB,XTRA"},
		{"chains differ by address: B wins", in(ok("P1a", "eu", addr, tlsconfig.X25519MLKEM768, clean, p.i384.cert), ok("P1a", "eu", "198.51.100.8", tlsconfig.X25519MLKEM768, bad, p.i256.cert)), ClassB, "HYB,ADDR"},
	}
	for _, c := range cases {
		r := ClassifyEndpoint(c.in, ChromeP256)
		if r.Class != c.class || codes(r.Findings) != c.codes || r.Status != StatusMeasured {
			t.Errorf("%s: class %s findings %q status %s, want %s %q", c.name, r.Class, codes(r.Findings), r.Status, c.class, c.codes)
		}
	}

	// INC, CTD and EDGE.
	only := in(ok("P1a", "eu", addr, tlsconfig.X25519MLKEM768, clean))
	only.Fetched = []*x509.Certificate{p.i384.cert}
	only.Edge = "cloudfront"
	spki := []byte("not the issuer's key hash........")
	only.CTIssuerSPKI, only.CTIssuerClass = spki, "ecdsa-p256"
	r := ClassifyEndpoint(only, ChromeP256)
	if r.Class != ClassA || codes(r.Findings) != "HYB,INC,CTD,EDGE" {
		t.Errorf("fetched issuer: class %s findings %q", r.Class, codes(r.Findings))
	}
	// Without a fetch, the classifier asks for the leaf's issuer URL: none here.
	only.Fetched = nil
	if r := ClassifyEndpoint(only, ChromeP256); r.Class != ClassE || len(r.FetchURLs) != 0 {
		t.Errorf("served leaf only: class %s fetch %v", r.Class, r.FetchURLs)
	}
}

func TestEndpointDrop(t *testing.T) {
	for _, f := range fixtures(t) {
		if !strings.HasPrefix(f.name, "F11") {
			continue
		}
		chain := append([]*x509.Certificate{f.in.Leaf}, f.in.Pool...)
		r := ClassifyEndpoint(EndpointInput{Host: f.in.DNSName, Now: now, Anchors: f.in.Anchors,
			Obs: []Observation{ok("P1a", "eu", "198.51.100.9", tlsconfig.X25519, chain...)}}, ChromeP256)
		if r.Class != ClassB || !strings.Contains(codes(r.Findings), "DROP") {
			t.Errorf("F11 endpoint: class %s findings %q", r.Class, codes(r.Findings))
		}
	}
}

func TestNotMeasured(t *testing.T) {
	for _, c := range []struct {
		obs  []Observation
		want string
	}{
		{nil, "no probe result"},
		{[]Observation{fail("P1a", "eu", "denylisted"), fail("P1c", "eu", "denylisted")}, "opted out"},
		{[]Observation{fail("P1a", "eu", "guard_refused")}, "address refused"},
		{[]Observation{fail("P1b", "eu", "tls_alert:40"), fail("P1a", "eu", "connect_timeout"), fail("P1a", "us", "connect_timeout")}, "connect_timeout"},
		{[]Observation{fail("P1a", "eu", "tls_alert:112")}, "tls_alert:112"},
	} {
		r := ClassifyEndpoint(EndpointInput{Host: "n.test", Now: now, Obs: c.obs}, ChromeP256)
		if r.Status != StatusNotMeasured || r.NotMeasuredReason != c.want || r.Class != 0 {
			t.Errorf("%v: status %s reason %q class %q", c.obs, r.Status, r.NotMeasuredReason, r.Class)
		}
		if !strings.HasPrefix(NotMeasuredText(r.NotMeasuredReason), "Not measured") {
			t.Errorf("%q: text %q", c.want, NotMeasuredText(r.NotMeasuredReason))
		}
	}
}

func TestWordingComplete(t *testing.T) {
	for _, c := range []Class{ClassA, ClassB, ClassC, ClassD, ClassE} {
		if Wording(c, "") == "" || Headline(c) == "" {
			t.Errorf("class %s has no wording", c)
		}
		if strings.Contains(strings.ToLower(Wording(c, "")), "fail") {
			t.Errorf("class %s wording says fail; the plan never does", c)
		}
	}
	for _, code := range FindingOrder {
		if Findings[code].Title == "" {
			t.Errorf("finding %s has no title", code)
		}
	}
	if len(Findings) != len(FindingOrder) {
		t.Errorf("%d findings described, %d ordered", len(Findings), len(FindingOrder))
	}
}
