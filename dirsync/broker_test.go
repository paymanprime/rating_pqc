package dirsync

import (
	"testing"
)

// The shapes the Events API documents, and the older one whose address is
// only in emails.
func TestParseEvent(t *testing.T) {
	for _, c := range []struct {
		raw, typ, dir, email, group string
		err                         bool
	}{
		{`{"id":"event_1","event":"dsync.user.created","created_at":"2027-11-15T09:00:00.123Z",
		   "data":{"id":"directory_user_1","directory_id":"directory_1","organization_id":"org_1","email":"Ana@Bank.example","state":"active","first_name":"Ana","last_name":"Lee"}}`,
			"dsync.user.created", "directory_1", "ana@bank.example", "", false},
		{`{"id":"event_2","event":"dsync.user.updated","created_at":"2027-11-15T09:00:00Z",
		   "data":{"id":"directory_user_1","directory_id":"directory_1","emails":[{"primary":false,"value":"x@other.example"},{"primary":true,"value":"ana@bank.example"}],"state":"inactive"}}`,
			"dsync.user.updated", "directory_1", "ana@bank.example", "", false},
		{`{"id":"event_3","event":"dsync.group.user_added","created_at":"2027-11-15T09:00:00Z",
		   "data":{"directory_id":"directory_1","user":{"id":"directory_user_1","email":"ana@bank.example"},"group":{"id":"directory_group_1","name":"Risk","organization_id":"org_1"}}}`,
			"dsync.group.user_added", "directory_1", "ana@bank.example", "directory_group_1", false},
		{`{"id":"event_4","event":"dsync.deleted","created_at":"2027-11-15T09:00:00Z","data":{"id":"directory_1","organization_id":"org_1","state":"deleting"}}`,
			"dsync.deleted", "directory_1", "", "", false},
		{`{"id":"event_5","event":"dsync.group.deleted","created_at":"2027-11-15T09:00:00Z","data":{"id":"directory_group_1","directory_id":"directory_1","name":"Risk"}}`,
			"dsync.group.deleted", "directory_1", "", "directory_group_1", false},
		{`{"id":"event_6","event":"user.created","created_at":"2027-11-15T09:00:00Z","data":{}}`, "", "", "", "", true},
		{`{"id":"event_7","event":"dsync.user.created","created_at":"yesterday","data":{}}`, "", "", "", "", true},
		{`{"id":"event_8","event":"dsync.group.user_added","created_at":"2027-11-15T09:00:00Z","data":{"directory_id":"d","user":{},"group":{"id":"g"}}}`, "", "", "", "", true},
		{`{"event":"dsync.user.created"}`, "", "", "", "", true},
		{`[1,2]`, "", "", "", "", true},
	} {
		e, err := ParseEvent([]byte(c.raw))
		if (err != nil) != c.err {
			t.Errorf("%s: error %v", c.raw, err)
			continue
		}
		if err != nil {
			continue
		}
		if e.Type != c.typ || e.Directory != c.dir || (c.email != "" && (e.User == nil || e.User.Email != c.email)) ||
			(c.group != "" && (e.Group == nil || e.Group.ID != c.group)) {
			t.Errorf("%s: %+v", c.raw, e)
		}
	}
}

// A late "added" to a group deleted since grants nothing; a group the
// broker never announced, first named by a membership, counts.
func TestDeletedGroupsStayDeleted(t *testing.T) {
	tn := tenant(t)
	u := user("ana")
	tn.Apply(E("1", "dsync.user.created", at(1), u, nil))
	tn.Apply(E("2", "dsync.group.user_added", at(2), u, &Group{ID: "g-all"}))
	if tn.Users["ana"].Role != "viewer" {
		t.Fatalf("a membership-first group granted %q", tn.Users["ana"].Role)
	}
	tn.Apply(E("3", "dsync.group.created", at(3), nil, &Group{ID: "g-admin", Name: "Admins"}))
	tn.Apply(E("4", "dsync.group.deleted", at(5), nil, &Group{ID: "g-admin"}))
	tn.Apply(E("5", "dsync.group.user_added", at(4), u, &Group{ID: "g-admin"}))
	tn.Apply(E("6", "dsync.group.created", at(4), nil, &Group{ID: "g-admin"}))
	if tn.Users["ana"].Role != "viewer" {
		t.Errorf("a late add to a deleted group granted %q", tn.Users["ana"].Role)
	}
	// Created again later, with ana still recorded as added: she is an owner.
	tn.Apply(E("7", "dsync.group.created", at(6), nil, &Group{ID: "g-admin", Name: "Admins"}))
	tn.Apply(E("8", "dsync.group.user_added", at(7), u, &Group{ID: "g-admin"}))
	if tn.Users["ana"].Role != "owner" {
		t.Errorf("after the group came back: %q", tn.Users["ana"].Role)
	}
	// An address moved outside the verified domains loses access.
	tn.Apply(E("9", "dsync.user.updated", at(8), &User{ID: "ana", Email: "ana@personal.example", State: "active"}, nil))
	if tn.Users["ana"].Access() != "" {
		t.Error("an address outside the domains kept access")
	}
}

func FuzzParseEvent(f *testing.F) {
	f.Add([]byte(`{"id":"event_1","event":"dsync.user.created","created_at":"2027-11-15T09:00:00Z","data":{"id":"u","directory_id":"d","email":"a@b.example","state":"active"}}`))
	f.Add([]byte(`{"id":"event_3","event":"dsync.group.user_added","created_at":"2027-11-15T09:00:00Z","data":{"directory_id":"d","user":{"id":"u"},"group":{"id":"g"}}}`))
	f.Add([]byte(`{"id":"event_4","event":"dsync.deleted","created_at":"2027-11-15T09:00:00Z","data":{"id":"d"}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := ParseEvent(b)
		if err != nil {
			return
		}
		tn, _ := NewTenant([]string{"b.example"}, map[string]string{"g": "owner"})
		tn.Apply(e) //nolint:errcheck
	})
}
