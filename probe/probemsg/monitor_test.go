package probemsg

import (
	"strings"
	"testing"
	"time"
)

func monGroup(m MonTarget) Group {
	return Group{V: Version3, Kind: KindMonitor, CheckID: MonitorID, GroupID: 7, Attempt: 1, Region: "us-east-1",
		Deadline: time.Date(2027, 1, 19, 10, 0, 0, 0, time.UTC), Mon: &m}
}

func TestMonitorValidate(t *testing.T) {
	ok := []MonTarget{
		{TargetID: 1, Protocol: ProtoTLS, Host: "api.example.com", Port: 8443, Addr: "192.0.2.10", Jobs: []MonJob{{ID: 1, Probe: "P1a"}, {ID: 2, Probe: "P2", Arg: "X25519MLKEM768"}}},
		{TargetID: 2, Protocol: ProtoSSH, Host: "sftp.example.com", Port: 22, Addr: "192.0.2.11", Jobs: []MonJob{{ID: 3, Probe: ProbeSSH}}},
		{TargetID: 3, Protocol: ProtoSMTP, Host: "mx1.example.com", Port: 25, Addr: "192.0.2.12", Jobs: []MonJob{{ID: 4, Probe: ProbeMX, Reprobe: true}}},
		{TargetID: 4, Protocol: ProtoDNSSEC, Host: "example.com", Jobs: []MonJob{{ID: 5, Probe: ProbeDNSKEY}}},
		{TargetID: 5, Protocol: ProtoOIDC, Host: "login.example.com", Port: 443, Domains: []string{"example.com"}, Jobs: []MonJob{{ID: 6, Probe: ProbeOIDC}}},
	}
	for _, m := range ok {
		if err := monGroup(m).Validate(); err != nil {
			t.Errorf("%s: %v", m.Protocol, err)
		}
	}
	bad := map[string]MonTarget{
		"no jobs":          {TargetID: 1, Protocol: ProtoTLS, Host: "a.example.com", Port: 443, Addr: "192.0.2.1"},
		"SSH probe on TLS": {TargetID: 1, Protocol: ProtoTLS, Host: "a.example.com", Port: 443, Addr: "192.0.2.1", Jobs: []MonJob{{ID: 1, Probe: ProbeSSH}}},
		"mail not on 25":   {TargetID: 1, Protocol: ProtoSMTP, Host: "a.example.com", Port: 587, Addr: "192.0.2.1", Jobs: []MonJob{{ID: 1, Probe: ProbeMX}}},
		"IPv6 address":     {TargetID: 1, Protocol: ProtoTLS, Host: "a.example.com", Port: 443, Addr: "2001:db8::1", Jobs: []MonJob{{ID: 1, Probe: "P1a"}}},
		"no address":       {TargetID: 1, Protocol: ProtoSSH, Host: "a.example.com", Port: 22, Jobs: []MonJob{{ID: 1, Probe: ProbeSSH}}},
		"DNSSEC with addr": {TargetID: 1, Protocol: ProtoDNSSEC, Host: "example.com", Addr: "192.0.2.1", Jobs: []MonJob{{ID: 1, Probe: ProbeDNSKEY}}},
		"unknown P2 group": {TargetID: 1, Protocol: ProtoTLS, Host: "a.example.com", Port: 443, Addr: "192.0.2.1", Jobs: []MonJob{{ID: 1, Probe: "P2", Arg: "X999"}}},
		"bad host":         {TargetID: 1, Protocol: ProtoTLS, Host: "a..example.com", Port: 443, Addr: "192.0.2.1", Jobs: []MonJob{{ID: 1, Probe: "P1a"}}},
		"bad domain":       {TargetID: 1, Protocol: ProtoOIDC, Host: "login.example.com", Port: 443, Domains: []string{"x/y"}, Jobs: []MonJob{{ID: 1, Probe: ProbeOIDC}}},
		"too many jobs":    {TargetID: 1, Protocol: ProtoTLS, Host: "a.example.com", Port: 443, Addr: "192.0.2.1", Jobs: make([]MonJob, MaxMonJobs+1)},
	}
	for name, m := range bad {
		if err := monGroup(m).Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	g := monGroup(ok[0])
	g.V = Version
	if g.Validate() == nil {
		t.Error("a version 2 monitor group was accepted")
	}
	g = monGroup(ok[0])
	g.CheckID = "0b8a3f5e-6c1d-4d1e-9a39-0e7c7d1f2a10"
	if g.Validate() == nil {
		t.Error("a monitor group with a check's ID was accepted")
	}
	g = Group{V: Version, Kind: KindProbe, CheckID: "c", GroupID: 1, Attempt: 1, Deadline: time.Now(), Addr: "192.0.2.1", Port: 443,
		Targets: []Target{{EndpointID: 1, Host: "a.example.com", Probes: []string{"P1a"}}}, Mon: ok[0].ptr()}
	if g.Validate() == nil {
		t.Error("a probe group carrying a monitor target was accepted")
	}
}

func (m MonTarget) ptr() *MonTarget { return &m }

func TestMonitorKeys(t *testing.T) {
	g := monGroup(MonTarget{})
	k := ResultKeyFor(g, "eu-central-1")
	if k != "results/monitor/eu-central-1/2027-01-19/7-1.json" || !strings.HasPrefix(k, "results/monitor/") {
		t.Fatal(k)
	}
	r, id, a, err := ParseMonitorResultKey(k)
	if err != nil || r != "eu-central-1" || id != 7 || a != 1 {
		t.Fatalf("%s %d %d %v", r, id, a, err)
	}
	for _, bad := range []string{"results/groups/us-east-1/x/1-1.json", "results/monitor/../x/1-1.json", "results/monitor/us-east-1/2027-1-1/1-1.json"} {
		if _, _, _, err := ParseMonitorResultKey(bad); err == nil {
			t.Errorf("%s parsed", bad)
		}
	}
}
