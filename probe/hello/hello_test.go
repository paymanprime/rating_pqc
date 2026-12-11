package hello

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
)

func serverCert(t testing.TB) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tm := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab.test"},
		DNSNames: []string{"lab.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tm, tm, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// exchange sends one hello to an in-process Go TLS server and returns its first flight.
func exchange(t *testing.T, cfg *tls.Config, rec []byte) (*Flight, error) {
	t.Helper()
	c, s := net.Pipe()
	go func() {
		srv := tls.Server(s, cfg)
		_ = srv.Handshake() // ends when the client hangs up
		_ = s.Close()
	}()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(rec); err != nil {
		return nil, err
	}
	return Read(c)
}

func spec(groups, shares []Group, versions ...uint16) Spec {
	if len(versions) == 0 {
		versions = []uint16{VersionTLS13}
	}
	return Spec{ServerName: "lab.test", Versions: versions, Groups: groups, Shares: shares, ALPN: []string{"h2", "http/1.1"}}
}

var (
	defaultsOnce sync.Once
	defaults     map[uint16]bool
)

// goSupports reports whether a Go server with default settings negotiates g,
// so the expectations hold on Go 1.24 (development) and 1.27.5 (CI and
// production). Go's default client offer lists exactly its default groups;
// a group the library can be asked for (pure ML-KEM on 1.27) may not be one.
func goSupports(g Group) bool {
	defaultsOnce.Do(func() {
		defaults = map[uint16]bool{}
		h, err := tlsconfig.Capture(context.Background(), &tls.Config{ServerName: "defaults.invalid", InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
		if err != nil {
			panic(err)
		}
		for _, x := range h.SupportedGroups {
			defaults[x] = true
		}
	})
	return defaults[uint16(g)]
}

// U-01.
func TestSharesHaveRFCSizes(t *testing.T) {
	for g, sz := range Sizes {
		if g == FFDHE2048 || g == FFDHE3072 {
			if _, err := Share(g); err == nil {
				t.Errorf("%v: finite-field shares must not be generated", g)
			}
			continue
		}
		b, err := Share(g)
		if err != nil {
			t.Fatal(g, err)
		}
		if len(b) != sz[0] {
			t.Errorf("%v: client share %d bytes, want %d", g, len(b), sz[0])
		}
	}
}

type want struct {
	kind  Kind
	group Group
	alert byte
}

// U-02: the hellos of the plan's evidence table against Go's server.
func TestAgainstGoServer(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{serverCert(t)}}
	orFail := func(g Group) want {
		if goSupports(g) {
			return want{KindServerHello, g, 0}
		}
		return want{KindAlert, 0, 40}
	}
	cases := []struct {
		name string
		s    Spec
		w    want
	}{
		{"hybrid with share", spec([]Group{X25519MLKEM768, X25519}, []Group{X25519MLKEM768, X25519}), want{KindServerHello, X25519MLKEM768, 0}},
		{"X25519 only", spec([]Group{X25519}, []Group{X25519}), want{KindServerHello, X25519, 0}},
		{"P-256 only", spec([]Group{P256}, []Group{P256}), want{KindServerHello, P256, 0}},
		{"P-384 only", spec([]Group{P384}, []Group{P384}), want{KindServerHello, P384, 0}},
		{"P-521 only", spec([]Group{P521}, []Group{P521}), want{KindServerHello, P521, 0}},
		{"empty key share: P2 asks hybrid", spec([]Group{X25519MLKEM768}, nil), want{KindHelloRetryRequest, X25519MLKEM768, 0}},
		{"empty key share: P2 asks X25519", spec([]Group{X25519}, nil), want{KindHelloRetryRequest, X25519, 0}},
		{"SecP256r1MLKEM768 only", spec([]Group{SecP256r1MLKEM768}, []Group{SecP256r1MLKEM768}), orFail(SecP256r1MLKEM768)},
		{"SecP384r1MLKEM1024 only", spec([]Group{SecP384r1MLKEM1024}, []Group{SecP384r1MLKEM1024}), orFail(SecP384r1MLKEM1024)},
		{"MLKEM1024 only", spec([]Group{MLKEM1024}, []Group{MLKEM1024}), orFail(MLKEM1024)},
		{"obsolete draft only", spec([]Group{X25519Kyber768D00}, []Group{X25519Kyber768D00}), want{KindAlert, 0, 40}},
		{"ffdhe2048 only, no share", spec([]Group{FFDHE2048}, nil), want{KindAlert, 0, 40}},
	}
	for _, c := range cases {
		h, err := Build(c.s)
		if err != nil {
			t.Fatal(c.name, err)
		}
		f, err := exchange(t, cfg, h.Record)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if err := Check(f, c.s); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if f.Kind != c.w.kind || (c.w.kind != KindAlert && f.Group != c.w.group) || (c.w.kind == KindAlert && f.AlertDesc != c.w.alert) {
			t.Errorf("%s: got kind %d group %v alert %d, want %+v", c.name, f.Kind, f.Group, f.AlertDesc, c.w)
			continue
		}
		t.Logf("ok  %-34s hello %4d bytes -> kind %d group %-18v share %4d alert %d", c.name, len(h.Record), f.Kind, f.Group, len(f.ServerShare), f.AlertDesc)
	}
}

// TestP4AgainstGoServer records how Go's server answers the P4 hellos.
func TestP4AgainstGoServer(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{serverCert(t)}}
	hs := []struct {
		name string
		s    Spec
		w    want
	}{
		{"H1 hybrid first, both shares", spec([]Group{X25519MLKEM768, X25519}, []Group{X25519MLKEM768, X25519}), want{KindServerHello, X25519MLKEM768, 0}},
		{"H2 X25519 first, both shares", spec([]Group{X25519, X25519MLKEM768}, []Group{X25519, X25519MLKEM768}), want{KindServerHello, X25519MLKEM768, 0}},
		{"H3 hybrid first, X25519 share", spec([]Group{X25519MLKEM768, X25519}, []Group{X25519}), want{KindHelloRetryRequest, X25519MLKEM768, 0}},
		{"H4 hybrid only, no share", spec([]Group{X25519MLKEM768}, nil), want{KindHelloRetryRequest, X25519MLKEM768, 0}},
	}
	for _, h := range hs {
		b, err := Build(h.s)
		if err != nil {
			t.Fatal(err)
		}
		f, err := exchange(t, cfg, b.Record)
		if err != nil {
			t.Fatalf("%s: %v", h.name, err)
		}
		if err := Check(f, h.s); err != nil {
			t.Fatalf("%s: %v", h.name, err)
		}
		if f.Kind != h.w.kind || f.Group != h.w.group {
			t.Errorf("%s: kind %d group %v, want %+v", h.name, f.Kind, f.Group, h.w)
		}
		t.Logf("%-32s -> kind %d group %v", h.name, f.Kind, f.Group)
	}
}

func TestTLS12OnlyHello(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{serverCert(t)}}
	s := spec([]Group{X25519, P256}, nil, VersionTLS12)
	h, err := Build(s)
	if err != nil {
		t.Fatal(err)
	}
	f, err := exchange(t, cfg, h.Record)
	if err != nil {
		t.Fatal(err)
	}
	if f.Kind != KindServerHello || f.Version != VersionTLS12 || !f.Downgrade {
		t.Fatalf("got kind %d version %04x downgrade %v", f.Kind, f.Version, f.Downgrade)
	}
	if err := Check(f, s); err != nil {
		t.Fatal(err)
	}
	t.Logf("TLS 1.2 hello: %d bytes, suite %04x, downgrade sentinel seen: %v", len(h.Record), f.Suite, f.Downgrade)
}

// TestBadSharesRefused: an ML-KEM key that fails the FIPS 203 modulus check,
// and a hybrid share of the wrong length, are both refused with alert 47:
// shares must be real.
func TestBadSharesRefused(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{serverCert(t)}}
	good, err := Share(X25519MLKEM768)
	if err != nil {
		t.Fatal(err)
	}
	modulus := append([]byte{}, good...)
	modulus[0] = 0xFF  // first coefficient's low 8 bits
	modulus[1] |= 0x0F // and high 4 bits: 0xFFF > q = 3329
	for name, share := range map[string][]byte{"ML-KEM key failing the modulus check": modulus, "share one byte short": good[:len(good)-1]} {
		s := spec([]Group{X25519MLKEM768}, []Group{X25519MLKEM768})
		s.shareOverride = map[Group][]byte{X25519MLKEM768: share}
		h, err := Build(s)
		if err != nil {
			t.Fatal(err)
		}
		f, err := exchange(t, cfg, h.Record)
		if err != nil || f.Kind != KindAlert || f.AlertDesc != 47 {
			t.Fatalf("%s: %v %+v", name, err, f)
		}
		t.Logf("%s -> alert %d", name, f.AlertDesc)
	}
}

// TestDropDesign builds the P6 drop-test hellos: small classical (P1c's offer),
// large classical (padded), and large hybrid (padded). Comparing the answers
// separates "large or split hellos are lost" from "the hybrid is refused".
func TestDropDesign(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{serverCert(t)}}
	small := spec([]Group{X25519, P256, P384}, []Group{X25519}, VersionTLS13, VersionTLS12)
	bigC := small
	bigC.PadTo = 2048
	bigH := spec([]Group{X25519MLKEM768, X25519}, []Group{X25519MLKEM768, X25519})
	bigH.PadTo = 2048
	for _, s := range []Spec{small, bigC, bigH} {
		h, err := Build(s)
		if err != nil {
			t.Fatal(err)
		}
		if s.PadTo > 0 && len(h.Record) != s.PadTo {
			t.Fatalf("padded record is %d bytes, want %d", len(h.Record), s.PadTo)
		}
		f, err := exchange(t, cfg, h.Record)
		if err != nil || f.Kind != KindServerHello {
			t.Fatalf("%d-byte hello: %v %+v", len(h.Record), err, f)
		}
		t.Logf("%4d-byte hello -> %v", len(h.Record), f.Group)
	}
	if _, err := Build(Spec{Versions: []uint16{VersionTLS13}, Groups: []Group{X25519}, PadTo: 100}); err == nil {
		t.Error("PadTo smaller than the hello accepted")
	}
}

// --- U-04 and the parser's refusals, on hand-made answers ---

func shMsg(version uint16, random []byte, sid int, suite uint16, comp byte, exts ...[]byte) []byte {
	var b []byte
	b = append(b, 0x03, 0x03)
	b = append(b, random...)
	b = append(b, byte(sid))
	b = append(b, make([]byte, sid)...)
	b = append(b, byte(suite>>8), byte(suite), comp)
	var e []byte
	for _, x := range exts {
		e = append(e, x...)
	}
	if exts != nil {
		b = append(b, byte(len(e)>>8), byte(len(e)))
		b = append(b, e...)
	}
	_ = version
	return append([]byte{2, byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))}, b...)
}

func ext(t uint16, data []byte) []byte {
	return append([]byte{byte(t >> 8), byte(t), byte(len(data) >> 8), byte(len(data))}, data...)
}

func versionExt(v uint16) []byte { return ext(43, []byte{byte(v >> 8), byte(v)}) }

func keyShareExt(g Group, n int) []byte {
	return ext(51, append([]byte{byte(g >> 8), byte(g), byte(n >> 8), byte(n)}, make([]byte, n)...))
}

func rec(typ byte, body []byte) []byte {
	return append([]byte{typ, 3, 3, byte(len(body) >> 8), byte(len(body))}, body...)
}

func randomBytes() []byte { return bytes.Repeat([]byte{7}, 32) }

func parse(b []byte) (*Flight, error) { return Read(bytes.NewReader(b)) }

// overlongExtensions is a complete ServerHello whose extension block claims
// ten bytes more than the message holds.
func overlongExtensions() []byte {
	m := shMsg(VersionTLS13, randomBytes(), 32, 0x1301, 0, versionExt(VersionTLS13), keyShareExt(X25519, 32))
	const at = 4 + 2 + 32 + 1 + 32 + 2 + 1
	n := int(m[at])<<8 | int(m[at+1]) + 10
	m[at], m[at+1] = byte(n>>8), byte(n)
	return m
}

func TestParserRefuses(t *testing.T) {
	good := shMsg(VersionTLS13, randomBytes(), 32, 0x1301, 0, versionExt(VersionTLS13), keyShareExt(X25519, 32))
	if f, err := parse(rec(22, good)); err != nil || f.Kind != KindServerHello || f.Group != X25519 {
		t.Fatalf("good ServerHello: %v %+v", err, f)
	}
	cases := map[string][]byte{
		"record over 2^14+256":            append([]byte{22, 3, 3, 0x41, 0x01}, make([]byte, 1<<14+257)...),
		"change_cipher_spec first":        rec(20, []byte{1}),
		"first message not a ServerHello": rec(22, []byte{11, 0, 0, 0}),
		"non-null compression":            rec(22, shMsg(VersionTLS13, randomBytes(), 32, 0x1301, 1, versionExt(VersionTLS13), keyShareExt(X25519, 32))),
		"session ID over 32 bytes":        rec(22, shMsg(VersionTLS13, randomBytes(), 33, 0x1301, 0, versionExt(VersionTLS13), keyShareExt(X25519, 32))),
		"duplicate extension":             rec(22, shMsg(VersionTLS13, randomBytes(), 32, 0x1301, 0, versionExt(VersionTLS13), versionExt(VersionTLS13), keyShareExt(X25519, 32))),
		"truncated extension block":       rec(22, overlongExtensions()),
		"TLS 1.3 without key_share":       rec(22, shMsg(VersionTLS13, randomBytes(), 32, 0x1301, 0, versionExt(VersionTLS13))),
		"wrong share length":              rec(22, shMsg(VersionTLS13, randomBytes(), 32, 0x1301, 0, versionExt(VersionTLS13), keyShareExt(X25519MLKEM768, 1119))),
		"retry for TLS 1.2":               rec(22, shMsg(VersionTLS12, hrrRandom, 32, 0x1301, 0, versionExt(VersionTLS12))),
		"alert of 3 bytes":                rec(21, []byte{2, 40, 0}),
		"an HTTP answer":                  []byte("HTTP/1.1 400 Bad Request\r\n\r\n"),
		"total over 64 KB":                bytes.Repeat(rec(22, []byte{2, 0x10, 0, 0}), 20),
	}
	for name, b := range cases {
		if f, err := parse(b); !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: accepted or wrong error: %v %+v", name, err, f)
		}
	}
	// Truncation in the middle of the stream is an I/O error, not a protocol error.
	if _, err := parse(rec(22, good)[:20]); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("truncated stream: %v", err)
	}
}

func TestMessageSplitAcrossRecords(t *testing.T) {
	m := shMsg(VersionTLS13, randomBytes(), 32, 0x1301, 0, versionExt(VersionTLS13), keyShareExt(X25519MLKEM768, 1120))
	b := append(rec(22, m[:100]), rec(22, m[100:])...)
	f, err := parse(b)
	if err != nil || f.Group != X25519MLKEM768 || len(f.ServerShare) != 1120 {
		t.Fatalf("%v %+v", err, f)
	}
	alert, err := parse(rec(21, []byte{2, 70}))
	if err != nil || alert.Kind != KindAlert || alert.AlertDesc != 70 {
		t.Fatalf("alert: %v %+v", err, alert)
	}
}

func TestCheck(t *testing.T) {
	s := spec([]Group{X25519MLKEM768, X25519}, []Group{X25519})
	ok := []Flight{
		{Kind: KindServerHello, Version: VersionTLS13, Suite: 0x1301, Group: X25519},
		{Kind: KindHelloRetryRequest, Version: VersionTLS13, Suite: 0x1302, Group: X25519MLKEM768},
		{Kind: KindHelloRetryRequest, Version: VersionTLS13, Suite: 0x1301, Cookie: true},
		{Kind: KindAlert, AlertDesc: 40},
	}
	for i, f := range ok {
		if err := Check(&f, s); err != nil {
			t.Errorf("ok case %d: %v", i, err)
		}
	}
	bad := map[string]Flight{
		"ServerHello for a group not shared":  {Kind: KindServerHello, Version: VersionTLS13, Suite: 0x1301, Group: X25519MLKEM768},
		"ServerHello for a group not offered": {Kind: KindServerHello, Version: VersionTLS13, Suite: 0x1301, Group: P256},
		"retry for a group already shared":    {Kind: KindHelloRetryRequest, Version: VersionTLS13, Suite: 0x1301, Group: X25519},
		"retry naming no group, no cookie":    {Kind: KindHelloRetryRequest, Version: VersionTLS13, Suite: 0x1301},
		"version not offered":                 {Kind: KindServerHello, Version: VersionTLS12, Suite: 0xC02B},
		"suite not offered":                   {Kind: KindServerHello, Version: VersionTLS13, Suite: 0xC02B, Group: X25519},
	}
	for name, f := range bad {
		if err := Check(&f, s); !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: %v", name, err)
		}
	}
	t12 := spec([]Group{X25519}, nil, VersionTLS12)
	if err := Check(&Flight{Kind: KindServerHello, Version: VersionTLS12, Suite: 0x1301}, t12); err == nil {
		t.Error("TLS 1.3 suite accepted for a TLS 1.2-only offer")
	}
}

// U-03: the parser never panics and never accepts a TLS 1.3 server share of
// the wrong length.
func FuzzRead(f *testing.F) {
	f.Add([]byte{22, 3, 3, 0, 4, 2, 0, 0, 0})
	f.Add([]byte{21, 3, 3, 0, 2, 2, 40})
	f.Add(rec(22, shMsg(VersionTLS13, randomBytes(), 32, 0x1301, 0, versionExt(VersionTLS13), keyShareExt(X25519MLKEM768, 1120))))
	f.Add(rec(22, shMsg(VersionTLS13, hrrRandom, 32, 0x1301, 0, versionExt(VersionTLS13), ext(51, []byte{0x11, 0xEC}))))
	f.Fuzz(func(t *testing.T, b []byte) {
		fl, err := Read(bytes.NewReader(b))
		if err == nil && fl.Kind == KindServerHello && fl.Version == VersionTLS13 {
			if w, ok := Sizes[fl.Group]; ok && len(fl.ServerShare) != w[1] {
				t.Fatalf("accepted a %d-byte share for %v", len(fl.ServerShare), fl.Group)
			}
		}
	})
}
