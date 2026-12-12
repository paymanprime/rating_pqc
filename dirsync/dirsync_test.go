package dirsync

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

var t0 = time.Date(2027, 11, 1, 9, 0, 0, 0, time.UTC)

func at(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }

func tenant(t *testing.T) *Tenant {
	tn, err := NewTenant([]string{"bank.example"}, map[string]string{"g-risk": "analyst", "g-admin": "owner", "g-all": "viewer"})
	if err != nil {
		t.Fatal(err)
	}
	return tn
}

// E is an event in the test's shorthand.
func E(id, typ string, at time.Time, u *User, g *Group) Event {
	return Event{ID: id, Type: typ, CreatedAt: at, User: u, Group: g}
}

func user(id string) *User { return &User{ID: id, Email: id + "@bank.example", State: "active"} }

func TestInitialSyncAndShuffles(t *testing.T) {
	// An initial sync of 500 users in three groups, delivered in order, then
	// the same events shuffled and with every event sent twice: same result.
	var evs []Event
	n := 0
	ev := func(typ string, s int, u *User, g *Group) {
		n++
		evs = append(evs, E(fmt.Sprint("ev", n), typ, at(s), u, g))
	}
	for _, g := range []string{"g-all", "g-risk", "g-admin"} {
		ev("dsync.group.created", 0, nil, &Group{ID: g})
	}
	for i := 0; i < 500; i++ {
		u := user(fmt.Sprintf("u%03d", i))
		ev("dsync.user.created", 1, u, nil)
		ev("dsync.group.user_added", 2, u, &Group{ID: "g-all"})
		if i%10 == 0 {
			ev("dsync.group.user_added", 2, u, &Group{ID: "g-risk"})
		}
		if i%100 == 0 {
			ev("dsync.group.user_added", 2, u, &Group{ID: "g-admin"})
		}
	}
	roles := func(tn *Tenant) map[string]int {
		r := map[string]int{}
		for _, m := range tn.Users {
			r[m.Role]++
		}
		return r
	}
	a := tenant(t)
	for _, e := range evs {
		if err := a.Apply(e); err != nil {
			t.Fatal(err)
		}
	}
	b := tenant(t)
	rg := rand.New(rand.NewPCG(1, 2))
	shuffled := append(append([]Event(nil), evs...), evs...)
	rg.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	for _, e := range shuffled {
		b.Apply(e)
	}
	ra, rb := roles(a), roles(b)
	t.Logf("initial sync of 500 users: roles %v; shuffled and doubled: %v", ra, rb)
	if ra["owner"] != 5 || ra["analyst"] != 45 || ra["viewer"] != 450 || fmt.Sprint(ra) != fmt.Sprint(rb) {
		t.Error("roles differ")
	}
}

func TestLifecycle(t *testing.T) {
	tn := tenant(t)
	u := user("ana")
	tn.Apply(E("1", "dsync.user.created", at(1), u, nil))
	tn.Apply(E("2", "dsync.group.user_added", at(2), u, &Group{ID: "g-risk"}))
	tn.Sessions["ana"] = 2
	tn.Keys = []*Key{{ID: "k1", Owner: "ana"}, {ID: "k2", Owner: "ana", Service: true}}
	if tn.Users["ana"].Role != "analyst" {
		t.Fatal("no role")
	}
	// Out of order: removal (t=4) arrives before a re-add that happened at t=3.
	tn.Apply(E("4", "dsync.group.user_removed", at(4), u, &Group{ID: "g-risk"}))
	tn.Apply(E("3", "dsync.group.user_added", at(3), u, &Group{ID: "g-risk"}))
	if tn.Users["ana"].Role != "" {
		t.Errorf("late re-add won: role %q", tn.Users["ana"].Role)
	}
	tn.Apply(E("5", "dsync.group.user_added", at(5), u, &Group{ID: "g-admin"}))
	// Suspended in the directory: sessions end, her personal key is revoked, the service key stays.
	tn.Apply(E("6", "dsync.user.updated", at(6), &User{ID: "ana", Email: "ana@bank.example", State: "inactive"}, nil))
	m := tn.Users["ana"]
	if m.Active || m.Role != "" || tn.Sessions["ana"] != 0 || !tn.Keys[0].Revoked || tn.Keys[1].Revoked {
		t.Errorf("deprovision incomplete: %+v sessions %d keys %+v %+v", m, tn.Sessions["ana"], *tn.Keys[0], *tn.Keys[1])
	}
	// A stale "active" update from before the suspension is ignored.
	tn.Apply(E("7", "dsync.user.updated", at(5), u, nil))
	if tn.Users["ana"].Active {
		t.Error("stale update reactivated the user")
	}
	// Reactivated later: role back from her groups; revoked keys stay revoked.
	tn.Apply(E("8", "dsync.user.updated", at(9), u, nil))
	if !tn.Users["ana"].Active || tn.Users["ana"].Role != "owner" || !tn.Keys[0].Revoked {
		t.Errorf("reactivation: %+v", *tn.Users["ana"])
	}
	// Group deleted: no per-member events; her owner role goes, as the group did.
	tn.Apply(E("9", "dsync.group.deleted", at(10), nil, &Group{ID: "g-admin"}))
	if tn.Users["ana"].Role != "" {
		t.Errorf("role after group deletion %q", tn.Users["ana"].Role)
	}
	// Outside the verified domains: not provisioned.
	tn.Apply(E("10", "dsync.user.created", at(11), &User{ID: "eve", Email: "eve@gmail.example", State: "active"}, nil))
	if tn.Users["eve"] != nil {
		t.Error("user from an unverified domain provisioned")
	}
	// Whole directory deleted: everyone goes, with no per-user events.
	tn.Apply(E("11", "dsync.user.created", at(12), user("bo"), nil))
	tn.Apply(E("12", "dsync.deleted", at(13), nil, nil))
	for id, m := range tn.Users {
		if m.Active {
			t.Errorf("%s still active after the directory was deleted", id)
		}
	}
	for _, l := range tn.Log {
		t.Log(l)
	}
	if _, err := NewTenant([]string{"bank.example"}, map[string]string{"g-sig": "signer"}); err == nil {
		t.Error("signer role granted from a directory")
	}
}
