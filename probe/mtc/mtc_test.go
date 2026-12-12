package mtc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestRelOID(t *testing.T) {
	// The example of draft-ietf-tls-trust-anchor-ids-06, Section 3: 32473.1 is {0x81, 0xfd, 0x59, 0x01}.
	s, err := RelOID([]byte{0x81, 0xfd, 0x59, 0x01})
	if err != nil || s != "32473.1" {
		t.Fatalf("got %q %v", s, err)
	}
	for _, id := range []string{"32473.1", "32473.100.1.8.42", "0", "127.128.16383.16384"} {
		b, err := EncodeRelOID(id)
		if err != nil {
			t.Fatal(err)
		}
		back, err := RelOID(b)
		if err != nil || back != id {
			t.Errorf("%s: round trip gave %q %v", id, back, err)
		}
	}
	for _, bad := range [][]byte{nil, {0x81}, {0x80, 0x01}, bytes.Repeat([]byte{1}, 33)} {
		if _, err := RelOID(bad); err == nil {
			t.Errorf("accepted %x", bad)
		}
	}
}

func ee(exts ...[]byte) []byte {
	var body []byte
	for _, e := range exts {
		body = append(body, e...)
	}
	m := append(binary.BigEndian.AppendUint16(nil, uint16(len(body))), body...)
	return append([]byte{8, 0, byte(len(m) >> 8), byte(len(m))}, m...)
}

func ext(typ uint16, data []byte) []byte {
	return append(binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, typ), uint16(len(data))), data...)
}

const testExt = 0xFFCE // a private-use code point; production uses the one IANA assigns

func TestAvailable(t *testing.T) {
	a, _ := EncodeRelOID("32473.100.1.8.42")
	b, _ := EncodeRelOID("32473.7")
	ids, ok, err := Available(ee(ext(16, []byte{0, 3, 2, 'h', '2'}), ext(testExt, Request([][]byte{a, b}))), testExt)
	if err != nil || !ok || len(ids) != 2 || ids[0] != "32473.100.1.8.42" || ids[1] != "32473.7" {
		t.Errorf("got %v %v %v", ids, ok, err)
	}
	if _, ok, err := Available(ee(ext(16, []byte{0, 3, 2, 'h', '2'})), testExt); ok || err != nil {
		t.Errorf("no extension: %v %v", ok, err)
	}
	for _, bad := range [][]byte{ee(ext(testExt, []byte{0, 0})), ee(ext(testExt, []byte{0, 2, 5, 1})), ee(ext(testExt, []byte{0, 1, 0})), {8, 0, 0}} {
		if _, _, err := Available(bad, testExt); err == nil {
			t.Errorf("accepted %x", bad)
		}
	}
	if !bytes.Equal(Request(nil), []byte{0, 0}) {
		t.Error("an empty request is a zero-length list")
	}
}

type algID struct{ Algorithm asn1.ObjectIdentifier }

// syntheticMTC builds a certificate with the outer shape the MTC draft gives:
// id-alg-mtcProof in both signature fields and an opaque proof as the signature value.
func syntheticMTC(t *testing.T, serial *big.Int, inner asn1.ObjectIdentifier) []byte {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(pub)
	name, _ := asn1.Marshal(pkix.Name{CommonName: "32473.100"}.ToRDNSequence())
	subj, _ := asn1.Marshal(pkix.Name{CommonName: "www.example.com"}.ToRDNSequence())
	tbs, err := asn1.Marshal(struct {
		Version  int `asn1:"explicit,tag:0"`
		Serial   *big.Int
		SigAlg   algID
		Issuer   asn1.RawValue
		Validity struct{ NotBefore, NotAfter time.Time }
		Subject  asn1.RawValue
		SPKI     asn1.RawValue
	}{2, serial, algID{inner}, asn1.RawValue{FullBytes: name},
		struct{ NotBefore, NotAfter time.Time }{time.Now().UTC().Truncate(time.Second), time.Now().Add(7 * 24 * time.Hour).UTC().Truncate(time.Second)},
		asn1.RawValue{FullBytes: subj}, asn1.RawValue{FullBytes: spki}})
	if err != nil {
		t.Fatal(err)
	}
	proof := append([]byte{0, 0}, bytes.Repeat([]byte{0xAB}, 64)...)
	der, err := asn1.Marshal(struct {
		TBS    asn1.RawValue
		SigAlg algID
		Sig    asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, algID{OIDMTCProof}, asn1.BitString{Bytes: proof, BitLength: 8 * len(proof)}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestClassify(t *testing.T) {
	serial := new(big.Int).SetUint64(3<<48 | 12345)
	der := syntheticMTC(t, serial, OIDMTCProof)
	l, err := Classify(der)
	if err != nil || !l.MTC || l.LogNumber != 3 || l.Index != 12345 {
		t.Fatalf("MTC: %+v %v", l, err)
	}
	_, perr := x509.ParseCertificate(der)
	t.Logf("synthetic MTC: log %d, index %d; Go's x509 parser says: %v", l.LogNumber, l.Index, perr)
	if _, err := Classify(syntheticMTC(t, big.NewInt(12345), OIDMTCProof)); err == nil {
		t.Error("serial below 2^48 accepted")
	}
	if _, err := Classify(syntheticMTC(t, serial, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2})); err == nil {
		t.Error("inner and outer algorithms that differ accepted")
	}
	// An ordinary certificate is classified, not rejected.
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	x, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if l, err := Classify(x); err != nil || l.MTC || l.SigAlg != "1.2.840.10045.4.3.2" {
		t.Errorf("X.509: %+v %v", l, err)
	}
	if _, err := Classify([]byte{0x30, 0x03, 1, 2, 3}); err == nil {
		t.Error("garbage accepted")
	}
}

func TestDetect(t *testing.T) {
	cfg := Config{ExtType: testExt, MTCCAs: []string{"32473.100"}}
	mtcLeaf := syntheticMTC(t, new(big.Int).SetUint64(8<<48|42), OIDMTCProof)
	landmark, _ := EncodeRelOID("32473.100.1.8.42")
	other, _ := EncodeRelOID("1.2.3")
	var requests [][][]byte
	fake := func(listed ...[]byte) Dialer {
		return func(req [][]byte) ([]byte, []byte, error) {
			requests = append(requests, req)
			if len(req) == 1 && bytes.Equal(req[0], landmark) {
				return ee(), mtcLeaf, nil
			}
			if len(listed) == 0 {
				return ee(), nil, nil
			}
			return ee(ext(testExt, Request(listed))), nil, nil
		}
	}
	r, err := Detect(cfg, fake(other, landmark))
	if err != nil || r.MTCCA != "32473.100" || r.Requested != "32473.100.1.8.42" || !r.Found() || r.Leaf.LogNumber != 8 || len(requests) != 2 || len(requests[0]) != 0 {
		t.Errorf("MTC server: %+v %v, requests %x", r, err, requests)
	}
	requests = nil
	if r, err := Detect(cfg, fake(other)); err != nil || r.MTCCA != "" || r.Leaf != nil || len(requests) != 1 {
		t.Errorf("trust anchors but no MTC CA: %+v %v", r, err)
	}
	requests = nil
	if r, err := Detect(cfg, fake()); err != nil || len(r.Available) != 0 || len(requests) != 1 {
		t.Errorf("no extension: %+v %v", r, err)
	}
}

// TestAgainstGoServer: a standard TLS 1.3 server that knows nothing of
// trust_anchors completes the handshake and simply lists nothing.
func TestAgainstGoServer(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "www.example.test"}, DNSNames: []string{"www.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }(c)
		}
	}()
	cfg := Config{ExtType: testExt, MTCCAs: []string{"32473.100"}}
	r, err := Detect(cfg, TCPDialer(l.Addr().String(), "www.example.test", cfg, 5*time.Second))
	if err != nil || !r.Asked || len(r.Available) != 0 || r.Leaf != nil {
		t.Fatalf("%+v %v", r, err)
	}
	_, leaf, _ := TCPDialer(l.Addr().String(), "www.example.test", cfg, 5*time.Second)(nil)
	c, _ := Classify(leaf)
	t.Logf("Go server: handshake with trust_anchors completed; listed %d IDs; leaf signature %s, MTC %v", len(r.Available), c.SigAlg, c.MTC)
}

func TestParseConfig(t *testing.T) {
	c, err := ParseConfig("ext=0xFFCE; cas=32473.100,32473.200")
	if err != nil || c.ExtType != 0xFFCE || len(c.MTCCAs) != 2 || !c.Configured() {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err := ParseConfig(""); err != nil || c.Configured() {
		t.Errorf("empty: %+v %v", c, err)
	}
	for _, bad := range []string{"ext=0", "ext=70000;cas=1", "cas=1.x", "ext=1", "mode=on", "ext"} {
		if _, err := ParseConfig(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func FuzzAvailable(f *testing.F) {
	a, _ := EncodeRelOID("32473.100.1.8.42")
	f.Add(ee(ext(testExt, Request([][]byte{a}))))
	f.Fuzz(func(t *testing.T, b []byte) { _, _, _ = Available(b, testExt) })
}

func FuzzClassify(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = Classify(b) })
}
