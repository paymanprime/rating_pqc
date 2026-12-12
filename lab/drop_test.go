package lab

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

// TestStage2Findings is U-07 in process, through the classifier: L16 (large
// hellos dropped) gives SPLIT, L17 (post-quantum hellos dropped) PQLOST, and
// the unfiltered hybrid server L10 neither, with P4 "retries for the hybrid".
// Two simulated regions run the same probes, as the two-region rule requires.
func TestStage2Findings(t *testing.T) {
	p, err := New("lab.test", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() { _ = p.ServeTLS(ln) }()
	ap := netip.MustParseAddrPort(ln.Addr().String())
	dial := tlsprobe.GuardedDial(func(netip.Addr) error { return nil }, time.Second)
	p1 := &tlsprobe.Prober{Dial: dial, HandshakeTimeout: 2 * time.Second}
	cr := &codecprobe.Runner{Dial: dial, AnswerTimeout: 2 * time.Second}
	var anchors []classify.Anchor
	for _, c := range p.Anchors {
		anchors = append(anchors, classify.Anchor{Cert: c, EnforceExpiry: true, EnforceConstraints: true})
	}
	ctx := context.Background()
	for _, k := range []struct {
		host      string
		want, not []string
	}{
		{"l16.lab.test", []string{"PQF", "SPLIT"}, []string{"PQLOST", "POL", "HYB"}},
		{"l17.lab.test", []string{"PQF", "PQLOST"}, []string{"SPLIT", "POL", "HYB"}},
		{"l10.lab.test", []string{"HYB", "POL"}, []string{"SPLIT", "PQLOST", "PQF", "DRAFT", "HRR"}}, // P1a sends a hybrid share: no retry
	} {
		in := classify.EndpointInput{Host: k.host, Now: time.Now(), Anchors: anchors}
		tg := tlsprobe.Target{Addr: ap.Addr(), Port: ap.Port(), SNI: k.host}
		for attempt, region := range []string{"us-east-1", "eu-west-1"} {
			for _, probe := range tlsconfig.Probes {
				r := p1.Run(ctx, probe, tg)
				o := classify.Observation{Probe: probe.Name, Region: region, Addr: ap.Addr(), Outcome: r.Outcome, Version: r.Version, CurveID: r.CurveID, HRR: r.HRR}
				for _, der := range r.Chain {
					c, _ := x509.ParseCertificate(der)
					o.Chain = append(o.Chain, c)
				}
				in.Obs = append(in.Obs, o)
			}
			for _, n := range codecprobe.Hellos([]string{codecprobe.JobP4, codecprobe.JobDrop, codecprobe.JobDraft}) {
				in.Codec = append(in.Codec, classify.CodecObs{Region: region, Attempt: attempt + 1, Obs: cr.Run(ctx, n, tg)})
			}
		}
		res := classify.ClassifyEndpoint(in, classify.ChromeP256)
		has := map[string]bool{}
		var codes []string
		for _, f := range res.Findings {
			has[f.Code] = true
			codes = append(codes, f.Code)
		}
		for _, w := range k.want {
			if !has[w] {
				t.Errorf("%s: %s missing from %v (stage 2: %+v)", k.host, w, codes, res.Stage2)
			}
		}
		for _, n := range k.not {
			if has[n] {
				t.Errorf("%s: %s present in %v", k.host, n, codes)
			}
		}
		t.Logf("%-13s class %s, findings %v, policy %s, drop %s", k.host, res.Class, codes, res.Stage2.Policy, res.Stage2.Drop)
	}
}
