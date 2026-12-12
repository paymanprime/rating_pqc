package classify

import (
	"net/netip"
	"testing"

	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/policy"
)

func codec(region string, attempt int, name, outcome, kind string, group uint16, alert int) CodecObs {
	return CodecObs{Region: region, Attempt: attempt, Obs: codecprobe.Observation{Probe: name, Outcome: outcome, Kind: kind, Group: group, Alert: alert, Version: hello.VersionTLS13}}
}

const (
	hy = uint16(hello.X25519MLKEM768)
	x  = uint16(hello.X25519)
)

func sh(region string, att int, name string, g uint16) CodecObs {
	return codec(region, att, name, codecprobe.Answer, codecprobe.KindServerHello, g, 0)
}
func rt(region string, att int, name string, g uint16) CodecObs {
	return codec(region, att, name, codecprobe.Answer, codecprobe.KindRetry, g, 0)
}
func lost(region string, att int, name string) CodecObs {
	return codec(region, att, name, codecprobe.Lost, "", 0, 0)
}

func p1(probe, region, outcome string, group uint16) Observation {
	return Observation{Probe: probe, Region: region, Addr: netip.MustParseAddr("192.0.2.1"), Outcome: outcome, CurveID: group}
}

func TestStage2Policy(t *testing.T) {
	in := EndpointInput{
		Obs: []Observation{p1("P1c", "us-east-1", "ok", x)},
		Codec: []CodecObs{sh("us-east-1", 1, codecprobe.H1, hy), sh("us-east-1", 1, codecprobe.H2, hy), rt("us-east-1", 1, codecprobe.H3, hy),
			rt("us-east-1", 1, codecprobe.H4, hy), sh("us-east-1", 1, codecprobe.LC, x)},
	}
	r := Stage2(in)
	if r.Policy != policy.RetriesForPQ || r.Drop != codecprobe.DropNone || r.Draft {
		t.Fatalf("%+v", r)
	}
	in.Codec = append(in.Codec, sh("us-east-1", 1, codecprobe.Draft, uint16(hello.X25519Kyber768D00)))
	if !Stage2(in).Draft {
		t.Error("draft not seen")
	}
	if Stage2(EndpointInput{}).Ran {
		t.Error("no codec hellos, but Ran")
	}
}

func TestStage2DropNeedsBothRegions(t *testing.T) {
	r1 := []CodecObs{lost("us-east-1", 1, codecprobe.H1), lost("us-east-1", 1, codecprobe.LC)}
	obs := []Observation{p1("P1c", "us-east-1", "ok", x), p1("P1c", "eu-west-1", "ok", x)}
	one := Stage2(EndpointInput{Obs: obs, Codec: r1})
	if one.Drop != codecprobe.DropInconclusive || len(one.DropRegions) != 1 || one.DropRegions[0] != codecprobe.DropSplit {
		t.Fatalf("one region: %+v", one)
	}
	both := Stage2(EndpointInput{Obs: obs, Codec: append(r1, lost("eu-west-1", 2, codecprobe.H1), lost("eu-west-1", 2, codecprobe.LC))})
	if both.Drop != codecprobe.DropSplit {
		t.Fatalf("two regions: %+v", both)
	}
	transient := Stage2(EndpointInput{Obs: obs, Codec: append(r1, sh("eu-west-1", 2, codecprobe.H1, hy), sh("eu-west-1", 2, codecprobe.LC, x))})
	if transient.Drop != codecprobe.DropNone {
		t.Fatalf("loss not repeated: %+v", transient)
	}
}

func TestStage2Findings(t *testing.T) {
	out := &EndpointResult{}
	codes := func(fs []Finding) map[string]map[string]any {
		m := map[string]map[string]any{}
		for _, f := range fs {
			m[f.Code] = f.Detail
		}
		return m
	}
	// Classical P1a; P4 "classical first": CLS says the hybrid is supported, and POL is reported.
	in := EndpointInput{
		Obs: []Observation{p1("P1a", "us-east-1", "ok", x), p1("P1b", "us-east-1", "tls_alert:40", 0), p1("P1c", "us-east-1", "ok", x)},
		Codec: []CodecObs{sh("us-east-1", 1, codecprobe.H1, x), sh("us-east-1", 1, codecprobe.H2, x), sh("us-east-1", 1, codecprobe.H3, x),
			rt("us-east-1", 1, codecprobe.H4, hy), sh("us-east-1", 1, codecprobe.LC, x)},
	}
	// findings() counts a handshake as completed only with a chain.
	ok := func(o *Observation) { o.Chain = append(o.Chain, nil) }
	ok(&in.Obs[0])
	ok(&in.Obs[2])
	out.Stage2 = Stage2(in)
	m := codes(findings(in, out))
	if m[FindCLS]["hybrid_supported"] != true || m[FindPOL]["class"] != string(policy.ClassicalFirst) {
		t.Errorf("classical first: %+v", m)
	}
	// P1a fails in both regions, P1c answers, the drop test confirms SPLIT: PQF names it.
	in = EndpointInput{
		Obs: []Observation{p1("P1a", "us-east-1", "reset", 0), p1("P1a", "eu-west-1", "reset", 0), p1("P1c", "us-east-1", "ok", x), p1("P1c", "eu-west-1", "ok", x)},
		Codec: []CodecObs{lost("us-east-1", 1, codecprobe.H1), lost("us-east-1", 1, codecprobe.LC), sh("us-east-1", 1, codecprobe.H2, hy),
			lost("eu-west-1", 2, codecprobe.H1), lost("eu-west-1", 2, codecprobe.LC)},
	}
	ok(&in.Obs[2])
	ok(&in.Obs[3])
	out.Stage2 = Stage2(in)
	m = codes(findings(in, out))
	if m[FindPQF]["cause"] != FindSPLIT {
		t.Errorf("PQF cause: %+v", m)
	}
	if _, has := m[FindSPLIT]; !has {
		t.Errorf("SPLIT missing: %+v", m)
	}
	if _, has := m[FindPOL]; has {
		t.Errorf("an inconclusive policy must not be reported: %+v", m)
	}
	for _, c := range []string{FindPOL, FindSPLIT, FindPQLOST, FindDRAFT} {
		if _, ok := Findings[c]; !ok {
			t.Errorf("%s has no wording", c)
		}
		found := false
		for _, o := range FindingOrder {
			found = found || o == c
		}
		if !found {
			t.Errorf("%s not in FindingOrder", c)
		}
	}
	for _, c := range []policy.Class{policy.Required, policy.RetriesForPQ, policy.PrefersPQ, policy.ClientLed, policy.ClassicalFirst, policy.NoHybrid} {
		if PolicyWording(c) == "" || PolicyHeadline(c) == "Inconclusive" {
			t.Errorf("%s has no wording", c)
		}
	}
}
