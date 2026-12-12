package monitor

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/dnskey"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/probe/sshprobe"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

// chain makes a leaf signed by a CA: an ECDSA P-256 leaf under an RSA-3072
// CA unless told otherwise. It returns the hashes and the DER by hash.
var chains sync.Map // curve name -> cachedChain: RSA-3072 keys are slow to make

type cachedChain struct {
	hashes []string
	certs  map[string][]byte
}

func chain(t *testing.T, leafCurve elliptic.Curve) ([]string, map[string][]byte) {
	t.Helper()
	if c, ok := chains.Load(leafCurve.Params().Name); ok {
		cc := c.(cachedChain)
		return cc.hashes, cc.certs
	}
	h, c := makeChain(t, leafCurve)
	chains.Store(leafCurve.Params().Name, cachedChain{h, c})
	return h, c
}

func makeChain(t *testing.T, leafCurve elliptic.Curve) ([]string, map[string][]byte) {
	t.Helper()
	caKey, _ := rsa.GenerateKey(rand.Reader, 3072)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	k, _ := ecdsa.GenerateKey(leafCurve, rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "a.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, leaf, caCert, &k.PublicKey, caKey)
	certs := map[string][]byte{}
	var hs []string
	for _, d := range [][]byte{der, caDER} {
		h := sha256.Sum256(d)
		hs = append(hs, hex.EncodeToString(h[:]))
		certs[hs[len(hs)-1]] = d
	}
	return hs, certs
}

func tlsObs(group tls.CurveID, hashes []string, outcome string) probemsg.MonObs {
	return probemsg.MonObs{Probe: "P1a", Outcome: outcome, TLS: &probemsg.Observation{Chain: hashes,
		Result: tlsprobe.Result{Outcome: outcome, Version: tls.VersionTLS13, CurveID: uint16(group)}}}
}

func TestSummarizeTLS(t *testing.T) {
	hs, certs := chain(t, elliptic.P256())
	o := Summarize(tlsObs(tls.X25519MLKEM768, hs, tlsprobe.OK), certs)
	if o.Class != "tls|hybrid:X25519MLKEM768|ecdsa P-256>rsa 3072" || o.KEX.Group != "X25519MLKEM768" || len(o.Chain) != 2 ||
		!o.Chain[1].CA || o.Chain[1].Bits != 3072 || o.Chain[0].Param != "P-256" {
		t.Fatalf("%+v", o)
	}
	if !strings.Contains(o.Summary, "X25519MLKEM768, TLS 1.3, ecdsa P-256 certificate") {
		t.Errorf("summary %q", o.Summary)
	}
	c := Summarize(tlsObs(tls.X25519, hs, tlsprobe.OK), certs)
	if c.Class != "tls|classical:X25519|ecdsa P-256>rsa 3072" {
		t.Errorf("classical: %s", c.Class)
	}
	f := Summarize(tlsObs(0, nil, tlsprobe.ConnectTimeout), nil)
	if f.Class != "failed:unreachable" || f.KEX != nil || !Failed(f.Class) {
		t.Errorf("failure: %+v", f)
	}
	if g := Summarize(probemsg.MonObs{Probe: "P1a", Outcome: tlsprobe.Denylisted}, nil); g.Class != "failed:not_probed" {
		t.Errorf("opted out: %s", g.Class)
	}
	if n := Summarize(withProbe(tlsObs(tls.X25519, hs, tlsprobe.OK), "P1b"), certs); n.Class != "" {
		t.Error("P1b sets a class")
	}
}

func withProbe(o probemsg.MonObs, p string) probemsg.MonObs { o.Probe = p; return o }

func TestSummarizeOthers(t *testing.T) {
	s := Summarize(probemsg.MonObs{Probe: probemsg.ProbeSSH, Outcome: "ok", SSH: &sshprobe.Result{
		Offer: sshprobe.KexInit{Kex: []string{"mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com"}, Strict: true},
		Key:   &sshprobe.HostKey{Type: "ssh-ed25519"}}}, nil)
	if s.Class != "ssh|mlkem768x25519-sha256,curve25519-sha256|ssh-ed25519" || len(s.KEX.Offered) != 2 || s.KEX.Protocol != "ssh" {
		t.Errorf("SSH: %+v", s)
	}
	m := Summarize(probemsg.MonObs{Probe: probemsg.ProbeMX, Outcome: probemsg.OutcomeNoStartTLS}, nil)
	if m.Class != "smtp|no_starttls" {
		t.Errorf("mail: %+v", m)
	}
	hs, certs := chain(t, elliptic.P384())
	mx := withProbe(tlsObs(tls.X25519MLKEM768, hs, tlsprobe.OK), probemsg.ProbeMX)
	mx.TLS.HRR, mx.Mail = true, &probemsg.MailInfo{StartTLS: true}
	if o := Summarize(mx, certs); !strings.HasPrefix(o.Class, "smtp|hybrid") || o.Facts["retry"] != true || !strings.Contains(o.Summary, "HelloRetryRequest") {
		t.Errorf("mail retry: %+v", o)
	}
	d := Summarize(probemsg.MonObs{Probe: probemsg.ProbeDNSKEY, Outcome: "ok", DNSKEY: &dnskey.Result{Validated: true,
		Keys: []dnskey.Key{{Flags: 257, Algorithm: 13}, {Flags: 256, Algorithm: 13}, {Flags: 256, Algorithm: 8}}}}, nil)
	if d.Class != "dnssec|ECDSA P-256, RSA/SHA-256" {
		t.Errorf("DNSSEC: %q", d.Class)
	}
	u := Summarize(probemsg.MonObs{Probe: probemsg.ProbeDNSKEY, Outcome: "ok", DNSKEY: &dnskey.Result{}}, nil)
	if u.Class != "dnssec|unsigned" {
		t.Errorf("unsigned: %q", u.Class)
	}
	p4 := Summarize(probemsg.MonObs{Probe: codecprobe.JobP4, Codec: []codecprobe.Observation{
		{Probe: codecprobe.H2, Outcome: codecprobe.Answer, Kind: codecprobe.KindServerHello, Group: uint16(tls.X25519)},
		{Probe: codecprobe.H3, Outcome: codecprobe.Answer, Kind: codecprobe.KindRetry, Group: uint16(tls.X25519MLKEM768)},
		{Probe: codecprobe.H4, Outcome: codecprobe.Answer, Kind: codecprobe.KindAlert, Alert: 40},
		{Probe: codecprobe.H1, Outcome: codecprobe.Lost}}}, nil)
	if p4.Facts["pq_supported"] != true || p4.Class != "" {
		t.Errorf("P4: %+v", p4)
	}
	if got, want := fmt.Sprint(p4.Facts["p4"]), "map[H1:none H2:sh:X25519 H3:hrr:X25519MLKEM768 H4:alert:40]"; got != want {
		t.Errorf("P4 answers: %s, want %s", got, want)
	}
}

func TestMajority(t *testing.T) {
	hs, certs := chain(t, elliptic.P256())
	hy := Summarize(tlsObs(tls.X25519MLKEM768, hs, tlsprobe.OK), certs)
	cl := Summarize(tlsObs(tls.X25519, hs, tlsprobe.OK), certs)
	down := Summarize(tlsObs(0, nil, tlsprobe.Refused), nil)
	t0 := time.Date(2027, 1, 19, 9, 0, 0, 0, time.UTC)
	at := map[string]time.Time{"us-east-1": t0, "us-west-2": t0.Add(time.Hour), "eu-central-1": t0.Add(2 * time.Hour)}

	m, w, ok := Majority(map[string]Obs{"us-east-1": hy, "us-west-2": cl, "eu-central-1": hy}, at)
	if !ok || m.Class != hy.Class || w.Class != cl.Class {
		t.Errorf("two hybrid, one classical: %s worst %s", m.Class, w.Class)
	}
	m, w, _ = Majority(map[string]Obs{"us-east-1": down, "us-west-2": down, "eu-central-1": hy}, at)
	if m.Class != down.Class || w.Class != down.Class {
		t.Errorf("two failures outvote: %s", m.Class)
	}
	m, _, _ = Majority(map[string]Obs{"us-east-1": hy, "us-west-2": cl, "eu-central-1": down}, at)
	if m.Class != down.Class { // all different: the newest stands
		t.Errorf("three-way split: %s", m.Class)
	}
	m, _, _ = Majority(map[string]Obs{"us-west-2": cl}, at)
	if m.Class != cl.Class {
		t.Errorf("one region: %s", m.Class)
	}
	if _, _, ok := Majority(nil, nil); ok {
		t.Error("a majority of nothing")
	}
}
