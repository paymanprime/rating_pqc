// Package dirsync applies directory events (users and groups provisioned by
// the customer's identity provider through the SSO broker's Directory Sync)
// to a tenant's users, roles, sessions and API keys (Stage 6 plan,
// "Enterprise tier: directory sync"; T-2).
//
// Events can arrive twice, late or out of order, and some removals arrive as
// one event for many objects (a deleted group, a deleted directory). The
// reconciler is therefore idempotent by event ID, orders by event time per
// object, and treats those bulk events explicitly.
//
// Tenant is the directory's mirror and the rules; store.go loads it from the
// database and writes back what changed, with its effect on the tenant's
// users; jobs.go reads the broker's events and compares the mirror with the
// directory's own listing each night.
package dirsync

import (
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Role ranks: a user gets the highest tenant role any of their groups maps
// to. Only the three tenant roles of Stage 3 can come from a directory; staff
// roles (signer, worker) never can.
var rank = map[string]int{"": 0, "viewer": 1, "analyst": 2, "owner": 3}

// TenantRole reports whether r is a role a directory group may grant.
func TenantRole(r string) bool { return r != "" && rank[r] > 0 }

// Event is one directory event, as the broker's Events API gives it.
type Event struct {
	ID        string
	Type      string // dsync.user.created|updated|deleted, dsync.group.created|updated|deleted, dsync.group.user_added|user_removed, dsync.activated|deleted
	CreatedAt time.Time
	User      *User  // user events, membership events
	Group     *Group // group events, membership events
	Directory string // the broker's directory ID: routes the event to its tenant
	Org       string // the broker's organization ID: must be the tenant's
}

type User struct {
	ID, Email string
	Name      string
	State     string // active, inactive, or deleted (set here on a deletion)
}

type Group struct{ ID, Name string }

type Key struct {
	ID, Owner string
	Service   bool // owned by the tenant, not a person: survives its creator leaving
	Revoked   bool
}

// Tenant is one tenant's directory state.
type Tenant struct {
	Domains   []string          // verified email domains
	GroupRole map[string]string // directory group ID -> role
	Users     map[string]*Member
	Groups    map[string]string    // present groups: ID -> name
	members   map[[2]string]bool   // (group, user) -> member
	seen      map[string]time.Time // object key -> time of the last event applied
	done      map[string]bool      // event IDs already applied
	applied   []Event              // events applied since loading, in order
	Deleted   bool                 // the directory was deleted
	Sessions  map[string]int       // user -> open sessions (the in-memory model; the database ends them itself)
	Keys      []*Key
	Log       []string // what happened, for the tenant's audit log
}

type Member struct {
	User
	Active        bool
	Role          string
	Why           string // why the user has no access, when they have none
	Deprovisioned time.Time
}

// Access is the role the member holds now: none unless active with a role.
func (m *Member) Access() string {
	if m == nil || !m.Active {
		return ""
	}
	return m.Role
}

func NewTenant(domains []string, groupRole map[string]string) (*Tenant, error) {
	for g, r := range groupRole {
		if !TenantRole(r) {
			return nil, errors.New("group " + g + ": role " + r + " cannot be granted from a directory")
		}
	}
	return &Tenant{Domains: domains, GroupRole: groupRole, Users: map[string]*Member{}, Groups: map[string]string{},
		members: map[[2]string]bool{}, seen: map[string]time.Time{}, done: map[string]bool{}, Sessions: map[string]int{}}, nil
}

func (t *Tenant) domainOK(email string) bool {
	_, d, ok := strings.Cut(strings.ToLower(email), "@")
	if !ok {
		return false
	}
	for _, v := range t.Domains {
		if d == v {
			return true
		}
	}
	return false
}

// fresh reports whether an event is newer than the last one applied to key,
// and records it if so. Equal times apply, so replays of one event are
// harmless and the done set still stops them.
func (t *Tenant) fresh(key string, at time.Time) bool {
	if last, ok := t.seen[key]; ok && at.Before(last) {
		return false
	}
	t.seen[key] = at
	return true
}

// recompute sets a user's role from the groups they are in now. A membership
// counts only while its group exists, so a late "added" to a deleted group
// grants nothing.
func (t *Tenant) recompute(uid string) {
	m := t.Users[uid]
	if m == nil {
		return
	}
	best := ""
	for k, in := range t.members {
		if _, present := t.Groups[k[0]]; in && present && k[1] == uid && rank[t.GroupRole[k[0]]] > rank[best] {
			best = t.GroupRole[k[0]]
		}
	}
	if !m.Active {
		best = ""
	}
	m.Role = best
	if m.Active && best == "" {
		m.Why = "no group of theirs grants a role"
	} else if m.Active {
		m.Why = ""
	}
}

// RecomputeAll sets every user's role from the mappings: after a mapping
// changes.
func (t *Tenant) RecomputeAll() {
	for _, id := range t.userIDs() {
		t.recompute(id)
	}
}

func (t *Tenant) userIDs() []string {
	ids := make([]string, 0, len(t.Users))
	for id := range t.Users {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (t *Tenant) deprovision(uid string, at time.Time, why string) {
	m := t.Users[uid]
	if m == nil || !m.Active {
		return
	}
	m.Active, m.Role, m.Deprovisioned, m.Why = false, "", at, why
	t.Sessions[uid] = 0
	n := 0
	for _, k := range t.Keys {
		if k.Owner == uid && !k.Service && !k.Revoked {
			k.Revoked = true
			n++
		}
	}
	t.Log = append(t.Log, "deprovisioned "+m.Email+" ("+why+"): sessions ended, "+strconv.Itoa(n)+" personal API keys revoked")
}

// Applied returns the events applied since the tenant was loaded.
func (t *Tenant) Applied() []Event { return t.applied }

// Done reports whether an event has been applied.
func (t *Tenant) Done(id string) bool { return t.done[id] }

// Apply applies one event. It never returns an error for an event it can
// safely ignore; it returns one only for a malformed event.
func (t *Tenant) Apply(e Event) error {
	if t.done[e.ID] {
		return nil
	}
	switch e.Type {
	case "dsync.user.created", "dsync.user.updated":
		if e.User == nil {
			return errors.New("user event without user")
		}
		if !t.fresh("u:"+e.User.ID, e.CreatedAt) {
			break
		}
		m := t.Users[e.User.ID]
		if !t.domainOK(e.User.Email) {
			if m != nil {
				t.deprovision(e.User.ID, e.CreatedAt, "address outside the tenant's verified domains")
			}
			t.Log = append(t.Log, "not provisioned: "+e.User.Email+" is outside the tenant's verified domains")
			break
		}
		if m == nil {
			m = &Member{User: *e.User}
			t.Users[e.User.ID] = m
		}
		m.User = *e.User
		m.Email = strings.ToLower(m.Email)
		if e.User.State == "active" {
			m.Active = true
		} else {
			t.deprovision(e.User.ID, e.CreatedAt, "inactive in the directory")
		}
		t.recompute(e.User.ID)
	case "dsync.user.deleted":
		if e.User == nil {
			return errors.New("user event without user")
		}
		if t.fresh("u:"+e.User.ID, e.CreatedAt) {
			t.deprovision(e.User.ID, e.CreatedAt, "deleted in the directory")
			if m := t.Users[e.User.ID]; m != nil {
				m.State = "deleted"
			}
		}
	case "dsync.group.created", "dsync.group.updated":
		if e.Group == nil {
			return errors.New("group event without group")
		}
		if t.fresh("g:"+e.Group.ID, e.CreatedAt) {
			t.Groups[e.Group.ID] = e.Group.Name
			t.recomputeGroup(e.Group.ID)
		}
	case "dsync.group.deleted": // no user_removed events follow for its members
		if e.Group == nil {
			return errors.New("group event without group")
		}
		if t.fresh("g:"+e.Group.ID, e.CreatedAt) {
			delete(t.Groups, e.Group.ID)
			var affected []string
			for k, in := range t.members {
				if k[0] == e.Group.ID && in {
					affected = append(affected, k[1])
					t.members[k] = false // kept, with its time, so a late "added" stays stale
				}
			}
			sort.Strings(affected)
			for _, u := range affected {
				t.recompute(u)
			}
		}
	case "dsync.group.user_added", "dsync.group.user_removed":
		if e.User == nil || e.Group == nil {
			return errors.New("membership event without user or group")
		}
		// A group first named by a membership event exists (the broker may
		// not have sent its creation, as for a directory linked late); one
		// deleted stays deleted.
		if _, ever := t.seen["g:"+e.Group.ID]; !ever {
			if _, ok := t.Groups[e.Group.ID]; !ok {
				t.Groups[e.Group.ID] = e.Group.Name
			}
		}
		k := [2]string{e.Group.ID, e.User.ID}
		if t.fresh("m:"+k[0]+"/"+k[1], e.CreatedAt) {
			t.members[k] = e.Type == "dsync.group.user_added"
			t.recompute(e.User.ID)
		}
	case "dsync.deleted": // no per-user events follow
		t.Deleted = true
		for _, id := range t.userIDs() {
			t.deprovision(id, e.CreatedAt, "directory deleted")
		}
	case "dsync.activated":
	default:
		return errors.New("unknown event " + e.Type)
	}
	t.done[e.ID] = true
	t.applied = append(t.applied, e)
	return nil
}

// recomputeGroup recomputes the members of one group (it was created again).
func (t *Tenant) recomputeGroup(g string) {
	var us []string
	for k, in := range t.members {
		if k[0] == g && in {
			us = append(us, k[1])
		}
	}
	sort.Strings(us)
	for _, u := range us {
		t.recompute(u)
	}
}

// Members returns the users in a group now, sorted.
func (t *Tenant) Members(g string) []string {
	var us []string
	for k, in := range t.members {
		if k[0] == g && in {
			us = append(us, k[1])
		}
	}
	sort.Strings(us)
	return us
}

// GroupsOf returns the present groups a user is in, sorted.
func (t *Tenant) GroupsOf(uid string) []string {
	var gs []string
	for k, in := range t.members {
		if _, ok := t.Groups[k[0]]; ok && in && k[1] == uid {
			gs = append(gs, k[0])
		}
	}
	sort.Strings(gs)
	return gs
}

// Compare lists the differences between the mirror and the directory as the
// broker lists it now, as events dated at the listing's time, so applying
// them repairs the mirror under the same rules. Only users in the tenant's
// verified domains count: others are never provisioned. Each event's ID
// starts with prefix, so a comparison applied twice changes nothing.
func (t *Tenant) Compare(l *Listing, at time.Time, prefix string) []Event {
	var out []Event
	ev := func(typ string, u *User, g *Group) {
		out = append(out, Event{ID: prefix + ":" + strconv.Itoa(len(out)+1), Type: typ, CreatedAt: at, User: u, Group: g})
	}
	listed := map[string]bool{}
	for _, g := range l.Groups {
		listed[g.ID] = true
		if name, ok := t.Groups[g.ID]; !ok || name != g.Name {
			ev("dsync.group.created", nil, &Group{ID: g.ID, Name: g.Name})
		}
	}
	var gone []string
	for id := range t.Groups {
		if !listed[id] {
			gone = append(gone, id)
		}
	}
	sort.Strings(gone)
	for _, id := range gone {
		ev("dsync.group.deleted", nil, &Group{ID: id, Name: t.Groups[id]})
	}
	users := map[string]bool{}
	sort.Slice(l.Users, func(i, j int) bool { return l.Users[i].ID < l.Users[j].ID })
	for _, u := range l.Users {
		if !t.domainOK(u.Email) && t.Users[u.ID] == nil {
			continue
		}
		users[u.ID] = true
		m := t.Users[u.ID]
		active := u.State == "active"
		if m == nil || m.Active != active || m.Email != strings.ToLower(u.Email) || m.Name != u.Name {
			ev("dsync.user.updated", u, nil)
		}
	}
	for _, id := range t.userIDs() {
		if m := t.Users[id]; m.Active && !users[id] {
			ev("dsync.user.deleted", &User{ID: id, Email: m.Email, Name: m.Name, State: "deleted"}, nil)
		}
	}
	var pairs [][2]string
	for k, in := range l.Member {
		if in && users[k[1]] && !t.members[k] {
			pairs = append(pairs, k)
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i][0]+"/"+pairs[i][1] < pairs[j][0]+"/"+pairs[j][1] })
	for _, k := range pairs {
		ev("dsync.group.user_added", &User{ID: k[1]}, &Group{ID: k[0], Name: t.Groups[k[0]]})
	}
	pairs = pairs[:0]
	for k, in := range t.members {
		if _, present := t.Groups[k[0]]; in && present && !l.Member[k] {
			pairs = append(pairs, k)
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i][0]+"/"+pairs[i][1] < pairs[j][0]+"/"+pairs[j][1] })
	for _, k := range pairs {
		ev("dsync.group.user_removed", &User{ID: k[1]}, &Group{ID: k[0], Name: t.Groups[k[0]]})
	}
	return out
}
