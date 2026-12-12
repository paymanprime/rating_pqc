package appenv

import (
	"testing"

	"github.com/paymanprime/rating_pqc/probe/probemsg"
)

func TestMessageGroups(t *testing.T) {
	check := probemsg.Group{CheckID: "6f1c2a90-1b2c-4d3e-8f00-123456789abc", GroupID: 5, Attempt: 1, Addr: "192.0.2.1"}
	mon := probemsg.Group{CheckID: probemsg.MonitorID, GroupID: 5, Attempt: 1, Mon: &probemsg.MonTarget{Addr: "192.0.2.9", Host: "a.example.com"}}
	dns := probemsg.Group{CheckID: probemsg.MonitorID, GroupID: 6, Attempt: 1, Mon: &probemsg.MonTarget{Host: "example.com"}}
	fetch := probemsg.Group{CheckID: check.CheckID, GroupID: 7, Attempt: 1}
	for g, want := range map[*probemsg.Group]string{&check: "192.0.2.1", &mon: "192.0.2.9", &dns: "name-example.com", &fetch: "fetch-" + check.CheckID} {
		if got := MessageGroup(*g); got != want {
			t.Errorf("%+v: %s, want %s", g, got, want)
		}
	}
	if DedupID(check) == DedupID(mon) {
		t.Error("a free-check group and a monitoring group with the same number share a deduplication ID")
	}
	if len(DedupID(fetch)) > 128 {
		t.Error("deduplication ID longer than SQS allows")
	}
}
