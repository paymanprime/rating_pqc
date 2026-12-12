package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/dirsync"
)

// dirBroker fakes the broker's directory listings for the screens: one
// directory per organisation, listed with its users and groups.
type dirBroker struct {
	mu     sync.Mutex
	users  []map[string]any
	groups []map[string]any
}

func (b *dirBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	q := r.URL.Query()
	var data []map[string]any
	switch r.URL.Path {
	case "/directories":
		data = []map[string]any{{"id": "directory_ALPHA-DIR", "organization_id": q.Get("organization_id"), "name": "Alpha Okta", "type": "okta scim v2.0", "state": "active"}}
	case "/directory_users":
		data = b.users
	case "/directory_groups":
		data = b.groups
	default:
		http.NotFound(w, r)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"data": data, "list_metadata": map[string]any{}}) //nolint:errcheck
}

// TestDirectoryScreens: an owner links the organisation's directory (never
// typing an identifier), the first listing seeds it, groups are mapped to
// roles and the members follow at once; an owner mapping waits for another
// owner; staff roles are refused; with the directory linked, invites and
// role changes go through the directory; an analyst sees none of it.
func TestDirectoryScreens(t *testing.T) {
	w := newWorld(t)
	owner, analyst := w.as(w.person("uAo")), w.as(w.person("uAa"))
	tenantA := w.tenant[gA]
	b := &dirBroker{}
	srv := httptest.NewServer(b)
	defer srv.Close()
	w.s.Directory = &dirsync.Broker{API: srv.URL, Key: "sk_test"}
	ctx := context.Background()

	must(t, owner.get("/app/settings/directory"), http.StatusOK, "Link our directory")
	must(t, analyst.get("/app/settings/directory"), http.StatusForbidden)
	must(t, analyst.post("/app/settings/directory/link", nil), http.StatusForbidden)
	must(t, owner.post("/app/settings/directory/link", url.Values{"directory": {"directory_SOMEONE-ELSES"}}), http.StatusBadRequest, "no active directory")
	must(t, owner.post("/app/settings/directory/link", nil), http.StatusSeeOther)
	var org string
	if err := w.su.QueryRow(`SELECT organization_id FROM pqr.dsync_directory WHERE tenant_id = $1 AND state = 'active'`, tenantA).Scan(&org); err != nil || org != "org_ALPHA-ORG" {
		t.Fatalf("linked under %q: %v", org, err)
	}
	var seeds int
	if err := w.su.QueryRow(`SELECT count(*) FROM public.job WHERE kind = 'dsync_compare' AND key LIKE 'seed:' || $1 || '%'`, tenantA).Scan(&seeds); err != nil || seeds != 1 {
		t.Fatalf("seed jobs %d %v", seeds, err)
	}

	// The seed: two groups, three people at the verified domain.
	grp := func(id, name string) map[string]any { return map[string]any{"id": id, "name": name} }
	usr := func(id, email string, gs ...map[string]any) map[string]any {
		return map[string]any{"id": id, "email": email, "first_name": "Dir", "last_name": id, "state": "active", "groups": gs}
	}
	risk, admins := grp("grp_risk", "Risk team"), grp("grp_admins", "PQR admins")
	b.groups = []map[string]any{risk, admins}
	b.users = []map[string]any{
		usr("du_1", "rita@alpha-sso-pqr.com", risk), usr("du_2", "ravi@alpha-sso-pqr.com", risk), usr("du_3", "ada@alpha-sso-pqr.com", admins),
		usr("du_4", "eve@elsewhere.example", admins),
	}
	j := &dirsync.Jobs{DB: w.app, Broker: w.s.Directory, Now: time.Now}
	if _, err := j.Compare(ctx, dirsync.CompareArgs{Tenant: tenantA, Seed: true}); err != nil {
		t.Fatal(err)
	}
	page := owner.get("/app/settings/directory").body
	if !strings.Contains(page, "Risk team") || !strings.Contains(page, "PQR admins") || !strings.Contains(page, "People not in your directory") {
		t.Fatalf("the directory page lacks its groups or the local people")
	}
	// Nobody has access yet: no group grants a role.
	count := func(role string) int {
		var n int
		if err := w.su.QueryRow(`SELECT count(*) FROM pqr.app_user WHERE tenant_id = $1 AND email LIKE '%@alpha-sso-pqr.com' AND removed_at IS NULL AND role = $2`,
			tenantA, role).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count("analyst")+count("owner") != 0 {
		t.Fatal("access before any mapping")
	}
	must(t, owner.post("/app/settings/directory/groups/grp_risk", url.Values{"role": {"analyst"}}), http.StatusSeeOther)
	if count("analyst") != 2 {
		t.Errorf("%d analysts after mapping the risk team", count("analyst"))
	}
	must(t, owner.post("/app/settings/directory/groups/grp_admins", url.Values{"role": {"signer"}}), http.StatusBadRequest, "Staff roles cannot come from a directory")
	must(t, owner.post("/app/settings/directory/groups/grp_admins", url.Values{"role": {"owner"}}), http.StatusSeeOther)
	if count("owner") != 0 {
		t.Error("an owner mapping applied before its approval")
	}
	must(t, owner.post("/app/settings/directory/groups/grp_admins/approve", nil), http.StatusBadRequest, "Another owner")
	// A second owner (local, from before the directory) approves.
	if _, err := w.su.Exec(`INSERT INTO pqr.app_user (id, email, tenant_id, role) VALUES ('a0000000-0000-4000-8000-0000000000b2', 'owner2@alpha.example', $1, 'owner')`, tenantA); err != nil {
		t.Fatal(err)
	}
	owner2 := w.as(principal{name: "uAo2", group: gA, user: "a0000000-0000-4000-8000-0000000000b2", email: "owner2@alpha.example"})
	if !strings.Contains(owner2.get("/app/settings/directory").body, "Approve owner") {
		t.Error("the second owner is not offered the approval")
	}
	must(t, owner2.post("/app/settings/directory/groups/grp_admins/approve", nil), http.StatusSeeOther)
	if count("owner") != 1 {
		t.Errorf("%d owners after the approval", count("owner"))
	}
	var eve int
	if err := w.su.QueryRow(`SELECT count(*) FROM pqr.app_user WHERE email = 'eve@elsewhere.example'`).Scan(&eve); err != nil || eve != 0 {
		t.Error("someone outside the verified domains was provisioned")
	}

	// The users page: the directory manages people now.
	users := owner.get("/app/users").body
	if !strings.Contains(users, "Your directory manages your people") || !strings.Contains(users, "rita@alpha-sso-pqr.com") || strings.Contains(users, "<h2>Invite</h2>") {
		t.Error("the users page does not reflect the directory")
	}
	must(t, owner.post("/app/users", url.Values{"email": {"new@alpha.example"}, "role": {"viewer"}}), http.StatusBadRequest, "add them there")
	var rita string
	if err := w.su.QueryRow(`SELECT id::text FROM pqr.app_user WHERE email = 'rita@alpha-sso-pqr.com'`).Scan(&rita); err != nil {
		t.Fatal(err)
	}
	must(t, owner.post("/app/users/"+rita, url.Values{"remove": {"1"}}), http.StatusBadRequest, "remove them there")
	must(t, owner.post("/app/users/"+w.ids["uAv"], url.Values{"role": {"owner"}}), http.StatusBadRequest, "manages roles")
	// Someone it did not provision may still be removed.
	must(t, owner.post("/app/users/"+w.ids["uAv"], url.Values{"remove": {"1"}}), http.StatusSeeOther)

	// Unmapping the risk team removes its members' access; an owner's own
	// change applies as made, without the pause.
	must(t, owner.post("/app/settings/directory/groups/grp_risk", url.Values{"role": {""}}), http.StatusSeeOther)
	if count("analyst") != 0 {
		t.Errorf("%d analysts after unmapping", count("analyst"))
	}
	// Unlinked: people keep their access, the owner manages them again.
	must(t, owner.post("/app/settings/directory/unlink", nil), http.StatusSeeOther)
	if count("owner") != 1 {
		t.Error("unlinking removed access")
	}
	if !strings.Contains(owner.get("/app/users").body, "<h2>Invite</h2>") {
		t.Error("invites are still off after unlinking")
	}
}

// TestServiceKeys: a personal key is revoked with its creator; a service
// key, or one made into one, survives.
func TestServiceKeys(t *testing.T) {
	w := newWorld(t)
	owner := w.as(w.person("uAo"))
	tenantA := w.tenant[gA]
	if _, err := w.su.Exec(`INSERT INTO pqr.app_user (id, email, tenant_id, role) VALUES ('a0000000-0000-4000-8000-0000000000b3', 'leaver@alpha.example', $1, 'owner')`, tenantA); err != nil {
		t.Fatal(err)
	}
	leaver := w.as(principal{name: "leaver", group: gA, user: "a0000000-0000-4000-8000-0000000000b3", email: "leaver@alpha.example"})
	for _, f := range []url.Values{
		{"name": {"personal-key"}, "scope": {"read"}, "days": {"90"}},
		{"name": {"service-key"}, "scope": {"read"}, "days": {"90"}, "service": {"1"}},
		{"name": {"converted-key"}, "scope": {"read"}, "days": {"90"}},
	} {
		must(t, leaver.post("/app/settings/api/keys", f), http.StatusOK, "it is not shown again")
	}
	var conv string
	if err := w.su.QueryRow(`SELECT id FROM pqr.api_key WHERE name = 'converted-key'`).Scan(&conv); err != nil {
		t.Fatal(err)
	}
	must(t, owner.post("/app/settings/api/keys/"+conv+"/service", nil), http.StatusSeeOther)
	if !strings.Contains(owner.get("/app/settings/api").body, "the organisation") {
		t.Error("the keys page does not say whose a key is")
	}
	must(t, owner.post("/app/users/a0000000-0000-4000-8000-0000000000b3", url.Values{"remove": {"1"}}), http.StatusSeeOther)
	got := map[string]bool{}
	rs, err := w.su.Query(`SELECT name, revoked_at IS NULL FROM pqr.api_key WHERE created_by = 'a0000000-0000-4000-8000-0000000000b3'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	for rs.Next() {
		var n string
		var live bool
		if err := rs.Scan(&n, &live); err != nil {
			t.Fatal(err)
		}
		got[n] = live
	}
	if got["personal-key"] || !got["service-key"] || !got["converted-key"] {
		t.Errorf("after the creator was removed: %v", got)
	}
}
