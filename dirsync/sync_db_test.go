package dirsync

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/store/storetest"
	"github.com/paymanprime/rating_pqc/tenancy"
)

const (
	tA     = "0000000a-0000-4000-8000-000000000000"
	tB     = "0000000b-0000-4000-8000-000000000000"
	ownerA = "0000000a-0000-4000-8000-0000000000a1"
	owner2 = "0000000a-0000-4000-8000-0000000000a2"
	dirA   = "directory_01AAAAAAAAAAAAAAAAAAAAAAAA"
	orgA   = "org_01AAAAAAAAAAAAAAAAAAAAAAAA"
	dirB   = "directory_01BBBBBBBBBBBBBBBBBBBBBBBB"
	orgB   = "org_01BBBBBBBBBBBBBBBBBBBBBBBB"
)

// fakeBroker serves the Events API and directory listings from memory, as
// WorkOS documents them: events oldest first after a cursor, 100 a page.
type fakeBroker struct {
	mu      sync.Mutex
	events  []map[string]any
	users   map[string][]map[string]any // directory -> users with groups
	groups  map[string][]map[string]any
	n       int
	calls   int
	srv     *httptest.Server
	lastKey string
}

func newFake(t *testing.T) *fakeBroker {
	f := &fakeBroker{users: map[string][]map[string]any{}, groups: map[string][]map[string]any{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeBroker) broker() *Broker { return &Broker{API: f.srv.URL, Key: "sk_test"} }

func (f *fakeBroker) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastKey = r.Header.Get("Authorization")
	q := r.URL.Query()
	page := func(data []map[string]any, after string) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data, "list_metadata": map[string]any{"after": after}}) //nolint:errcheck
	}
	switch r.URL.Path {
	case "/events":
		if q.Get("order") != "asc" || !strings.Contains(q.Get("events"), "dsync.group.user_added") {
			http.Error(w, "bad query", 400)
			return
		}
		start := 0
		if a := q.Get("after"); a != "" {
			for i, e := range f.events {
				if e["id"] == a {
					start = i + 1
				}
			}
		}
		end := min(start+PageSize, len(f.events))
		page(f.events[start:end], "")
	case "/directory_users":
		page(f.users[q.Get("directory")], "")
	case "/directory_groups":
		page(f.groups[q.Get("directory")], "")
	case "/directories":
		page([]map[string]any{{"id": dirA, "organization_id": q.Get("organization_id"), "name": "Bank Okta", "type": "okta scim v2.0", "state": "active"}}, "")
	default:
		http.NotFound(w, r)
	}
}

var d0 = time.Date(2027, 11, 15, 9, 0, 0, 0, time.UTC)

func (f *fakeBroker) add(typ string, at time.Time, data map[string]any) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	id := fmt.Sprintf("event_%026d", f.n)
	f.events = append(f.events, map[string]any{"object": "event", "id": id, "event": typ, "data": data, "created_at": at.Format(time.RFC3339Nano)})
	return id
}

func wuser(dir, org, id, state string) map[string]any {
	return map[string]any{"id": id, "directory_id": dir, "organization_id": org, "email": strings.ToUpper(id[:1]) + id[1:] + "@bank.example",
		"first_name": "First", "last_name": strings.ToUpper(id), "state": state}
}

func wgroup(dir, org, id string) map[string]any {
	return map[string]any{"id": id, "directory_id": dir, "organization_id": org, "name": "Group " + id}
}

func (f *fakeBroker) member(typ string, at time.Time, dir, org, uid, gid string) {
	f.add(typ, at, map[string]any{"directory_id": dir, "user": wuser(dir, org, uid, "active"), "group": wgroup(dir, org, gid)})
}

func setup(t *testing.T) (su, app *sql.DB) {
	t.Helper()
	su = storetest.New(t)
	app, _ = storetest.Roles(t, su)
	for _, q := range []string{
		`INSERT INTO pqr.tenant (id, name) VALUES ('` + tA + `', 'Alpha Bank'), ('` + tB + `', 'Beta')`,
		`INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) VALUES ('` + tA + `', 'dsync', true, 't'), ('` + tB + `', 'dsync', true, 't')`,
		`INSERT INTO pqr.app_user (id, email, tenant_id, role) VALUES ('` + ownerA + `', 'ana@bank.example', '` + tA + `', 'owner'),
		   ('` + owner2 + `', 'olu@bank.example', '` + tA + `', 'owner')`,
		`INSERT INTO pqr.tenant_domain (tenant_id, domain, token, added_by, verified_at) VALUES ('` + tA + `', 'bank.example', 't', '` + ownerA + `', now())`,
		`INSERT INTO pqr.dsync_directory (tenant_id, directory_id, organization_id, linked_by) VALUES ('` + tA + `', '` + dirA + `', '` + orgA + `', '` + ownerA + `'),
		   ('` + tB + `', '` + dirB + `', '` + orgB + `', gen_random_uuid())`,
		`INSERT INTO pqr.dsync_group_role (tenant_id, group_id, role, state, requested_by, approved_by, approved_at) VALUES
		   ('` + tA + `', 'g-admin', 'owner', 'active', '` + ownerA + `', '` + owner2 + `', now()),
		   ('` + tA + `', 'g-risk', 'analyst', 'active', '` + ownerA + `', NULL, NULL),
		   ('` + tA + `', 'g-all', 'viewer', 'active', '` + ownerA + `', NULL, NULL)`,
	} {
		if _, err := su.Exec(q); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	return su, app
}

func roles(t *testing.T, su *sql.DB) map[string]int {
	t.Helper()
	out := map[string]int{}
	rs, err := su.Query(`SELECT role, count(*) FROM pqr.app_user WHERE tenant_id = $1 AND removed_at IS NULL GROUP BY role`, tA)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	for rs.Next() {
		var r string
		var n int
		rs.Scan(&r, &n) //nolint:errcheck
		out[r] = n
	}
	return out
}

func one[T any](t *testing.T, db *sql.DB, q string, args ...any) T {
	t.Helper()
	var v T
	if err := db.QueryRow(q, args...).Scan(&v); err != nil {
		t.Fatalf("%v: %s", err, q)
	}
	return v
}

// TestDirectorySync is the reconciler against the database, with the
// broker's Events API faked as WorkOS documents it (X-02, the reconciler
// part): an initial sync of 50 users; a suspension that ends sessions and
// personal keys and keeps the service key; repeats and late events; a mass
// removal that pauses; an event from another organization; the directory
// deleted.
func TestDirectorySync(t *testing.T) {
	su, app := setup(t)
	ctx := context.Background()
	f := newFake(t)
	now := d0
	j := &Jobs{DB: app, Broker: f.broker(), Now: func() time.Time { return now }}

	// Initial sync: three groups, 50 users; every tenth an analyst, two owners.
	for _, g := range []string{"g-all", "g-risk", "g-admin", "g-unmapped"} {
		f.add("dsync.group.created", d0, wgroup(dirA, orgA, g))
	}
	for i := 0; i < 50; i++ {
		u := fmt.Sprintf("u%02d", i)
		f.add("dsync.user.created", d0.Add(time.Second), wuser(dirA, orgA, u, "active"))
		f.member("dsync.group.user_added", d0.Add(2*time.Second), dirA, orgA, u, "g-all")
		if i%10 == 0 {
			f.member("dsync.group.user_added", d0.Add(2*time.Second), dirA, orgA, u, "g-risk")
		}
		if i < 2 {
			f.member("dsync.group.user_added", d0.Add(2*time.Second), dirA, orgA, u, "g-admin")
		}
	}
	// Someone at another domain, and an event for B's directory carrying A's
	// organization: neither reaches A.
	f.add("dsync.user.created", d0.Add(time.Second), map[string]any{"id": "eve", "directory_id": dirA, "organization_id": orgA, "email": "eve@gmail.example", "state": "active"})
	f.add("dsync.user.created", d0.Add(time.Second), wuser(dirB, orgA, "mallory", "active"))
	rep, err := j.Poll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if f.lastKey != "Bearer sk_test" {
		t.Errorf("authorization %q", f.lastKey)
	}
	got := roles(t, su)
	t.Logf("initial sync: %d events in %d pages, %d skipped; roles %v", rep.Events, rep.Pages, rep.Skipped, got)
	// Two owners from the directory and the two who were there.
	if got["owner"] != 4 || got["analyst"] != 4 || got["viewer"] != 44 || rep.Pages != 2 || rep.Skipped != 1 {
		t.Fatalf("roles %v, report %+v", got, rep)
	}
	if n := one[int](t, su, `SELECT count(*) FROM pqr.app_user WHERE email LIKE 'eve@%' OR email LIKE 'mallory@%'`); n != 0 {
		t.Error("a user outside the tenant's domains, or another organization's, was provisioned")
	}
	if n := one[int](t, su, `SELECT count(*) FROM audit.log WHERE tenant_id = $1 AND action = 'dsync.provision' AND actor = 'directory'`, tA); n != 50 {
		t.Errorf("%d provisioning records in A's audit chain", n)
	}
	if after := one[string](t, su, `SELECT after FROM pqr.dsync_cursor`); after != f.events[len(f.events)-1]["id"] {
		t.Errorf("cursor at %s", after)
	}

	// The same events again (a cursor lost and reset): nothing changes.
	if _, err := su.Exec(`UPDATE pqr.dsync_cursor SET after = ''`); err != nil {
		t.Fatal(err)
	}
	before := one[int](t, su, `SELECT count(*) FROM audit.log WHERE tenant_id = $1`, tA)
	if _, err := j.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if after := one[int](t, su, `SELECT count(*) FROM audit.log WHERE tenant_id = $1`, tA); after != before {
		t.Errorf("replayed events wrote %d audit records", after-before)
	}

	// u05 has two sessions, a personal key and a service key; suspended in
	// the directory, the sessions end, the personal key is revoked, the
	// service key stays.
	u05 := one[string](t, su, `SELECT id::text FROM pqr.app_user WHERE email = 'u05@bank.example'`)
	for i, q := range []string{
		`INSERT INTO pqr.session (hash, email, user_id) VALUES ($2, 'u05@bank.example', $1), ($3, 'u05@bank.example', $1)`,
		`INSERT INTO pqr.api_key (id, tenant_id, name, scopes, secret_sha256, created_by, service) VALUES
		   ('aaaaaaaaaaaaaaaaaaaaaaa1', '` + tA + `', 'mine', '{read}', $2, $1, false), ('aaaaaaaaaaaaaaaaaaaaaaa2', '` + tA + `', 'svc', '{read}', $3, $1, true)`,
	} {
		h1, h2 := sha256.Sum256([]byte("1"+strconv.Itoa(i))), sha256.Sum256([]byte("2"+strconv.Itoa(i)))
		if _, err := su.Exec(q, u05, h1[:], h2[:]); err != nil {
			t.Fatal(err)
		}
	}
	f.add("dsync.user.updated", d0.Add(10*time.Second), wuser(dirA, orgA, "u05", "inactive"))
	// A late "active" update from before the suspension, delivered after it.
	f.add("dsync.user.updated", d0.Add(9*time.Second), wuser(dirA, orgA, "u05", "active"))
	// u07 leaves g-all and is in no other group: no role, no access.
	f.member("dsync.group.user_removed", d0.Add(10*time.Second), dirA, orgA, "u07", "g-all")
	// u01 (owner through g-admin): a removal at 12 arrives before a re-add at 11.
	f.member("dsync.group.user_removed", d0.Add(12*time.Second), dirA, orgA, "u01", "g-admin")
	f.member("dsync.group.user_added", d0.Add(11*time.Second), dirA, orgA, "u01", "g-admin")
	if _, err := j.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if n := one[int](t, su, `SELECT count(*) FROM pqr.session WHERE user_id = $1 AND revoked_at IS NULL`, u05); n != 0 {
		t.Errorf("%d sessions still open after suspension", n)
	}
	if one[bool](t, su, `SELECT revoked_at IS NULL FROM pqr.api_key WHERE id = 'aaaaaaaaaaaaaaaaaaaaaaa1'`) {
		t.Error("the personal key survived its owner's suspension")
	}
	if !one[bool](t, su, `SELECT revoked_at IS NULL FROM pqr.api_key WHERE id = 'aaaaaaaaaaaaaaaaaaaaaaa2'`) {
		t.Error("the service key was revoked")
	}
	if one[bool](t, su, `SELECT removed_at IS NULL FROM pqr.app_user WHERE email = 'u07@bank.example'`) {
		t.Error("a user in no mapped group kept access")
	}
	if r := one[string](t, su, `SELECT role FROM pqr.app_user WHERE email = 'u01@bank.example'`); r != "viewer" {
		t.Errorf("u01 is %s: the late re-add won", r)
	}
	if why := one[string](t, su, `SELECT detail FROM audit.log WHERE tenant_id = $1 AND action = 'dsync.deprovision' AND object = 'user:' || $2`, tA, u05); !strings.Contains(why, "inactive") {
		t.Errorf("deprovision recorded as %q", why)
	}

	// Reactivated: the role comes back from her groups; the key stays revoked.
	f.add("dsync.user.updated", d0.Add(20*time.Second), wuser(dirA, orgA, "u05", "active"))
	if _, err := j.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if r := one[string](t, su, `SELECT role FROM pqr.app_user WHERE email = 'u05@bank.example' AND removed_at IS NULL`); r != "viewer" {
		t.Errorf("u05 came back as %q", r)
	}
	if one[bool](t, su, `SELECT revoked_at IS NULL FROM pqr.api_key WHERE id = 'aaaaaaaaaaaaaaaaaaaaaaa1'`) {
		t.Error("reactivation restored a revoked key")
	}

	// Deleting g-all removes 44 viewers' only role at once: more than a
	// fifth of the users, so the removals are held and the directory paused.
	f.add("dsync.group.deleted", d0.Add(30*time.Second), wgroup(dirA, orgA, "g-all"))
	rep, err = j.Poll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ra := rep.Tenants[tA]
	if !ra.Paused || ra.Held < 40 || ra.Removed != 0 {
		t.Fatalf("mass removal: %+v", ra)
	}
	if n := one[int](t, su, `SELECT count(*) FROM pqr.app_user WHERE tenant_id = $1 AND removed_at IS NULL`, tA); n < 48 {
		t.Errorf("only %d users kept access while paused", n)
	}
	if paused, err := j.pausedCount(ctx); err != nil || paused != 1 {
		t.Errorf("paused directories %d %v", paused, err)
	}
	// While paused, a single removal is held too; someone re-added to a
	// mapped group is released from the hold.
	f.member("dsync.group.user_added", d0.Add(31*time.Second), dirA, orgA, "u21", "g-risk")
	if _, err := j.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if n := one[int](t, su, `SELECT count(*) FROM pqr.dsync_hold WHERE dir_user_id = 'u21'`); n != 0 {
		t.Error("a user given a role again stayed held")
	}
	// An owner applies the held removals.
	err = tenancy.Tx(ctx, app, tenancy.Principal{Tenant: tA, User: owner2, Role: tenancy.Owner, Actor: "user:olu@bank.example"}, func(tx *sql.Tx) error {
		n, err := Release(ctx, tx, tenancy.Principal{Tenant: tA, User: owner2, Role: tenancy.Owner, Actor: "user:olu@bank.example"}, true)
		t.Logf("owner applied %d held removals", n)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	got = roles(t, su)
	// Owners: the two who were there and u00 (u01 left g-admin); analysts:
	// g-risk's four and u21.
	if got["viewer"] != 0 || got["analyst"] != 5 || got["owner"] != 3 {
		t.Errorf("after the held removals: %v", got)
	}
	if one[bool](t, su, `SELECT paused_at IS NOT NULL FROM pqr.dsync_directory WHERE tenant_id = $1`, tA) {
		t.Error("still paused")
	}

	// Deleting the directory removes everyone it provisioned at once, pause
	// or no pause; the two owners who were there before it stay.
	f.add("dsync.deleted", d0.Add(40*time.Second), map[string]any{"id": dirA, "organization_id": orgA, "state": "deleting"})
	if _, err := j.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	got = roles(t, su)
	if got["analyst"] != 0 || got["owner"] != 2 || one[string](t, su, `SELECT state FROM pqr.dsync_directory WHERE tenant_id = $1`, tA) != "deleted" {
		t.Errorf("after the directory's deletion: %v", got)
	}
	// B saw nothing of A.
	if n := one[int](t, su, `SELECT count(*) FROM pqr.app_user WHERE tenant_id = $1`, tB); n != 0 {
		t.Errorf("%d users in B", n)
	}
}

// TestCompare: events lost (the cursor moved past them) are repaired by the
// nightly comparison with the broker's listing; differences two nights
// running are what pages.
func TestCompare(t *testing.T) {
	su, app := setup(t)
	ctx := context.Background()
	f := newFake(t)
	now := d0.Add(time.Hour)
	j := &Jobs{DB: app, Broker: f.broker(), Now: func() time.Time { return now }}
	withGroups := func(u map[string]any, gs ...string) map[string]any {
		var l []map[string]any
		for _, g := range gs {
			l = append(l, wgroup(dirA, orgA, g))
		}
		u["groups"] = l
		return u
	}
	f.users[dirA] = []map[string]any{
		withGroups(wuser(dirA, orgA, "ann", "active"), "g-admin", "g-all"),
		withGroups(wuser(dirA, orgA, "bob", "active"), "g-risk"),
		withGroups(wuser(dirA, orgA, "cy", "inactive"), "g-all"),
		withGroups(map[string]any{"id": "eve", "directory_id": dirA, "email": "eve@gmail.example", "state": "active"}, "g-admin"),
	}
	f.groups[dirA] = []map[string]any{wgroup(dirA, orgA, "g-admin"), wgroup(dirA, orgA, "g-risk"), wgroup(dirA, orgA, "g-all")}
	// The first comparison seeds the mirror (as when a directory is linked).
	reps, err := j.Compare(ctx, CompareArgs{Tenant: tA, Seed: true})
	if err != nil || len(reps) != 1 {
		t.Fatal(reps, err)
	}
	t.Logf("seed: %d differences, %+v", reps[0].Differences, reps[0].Report)
	if r := one[string](t, su, `SELECT role FROM pqr.app_user WHERE email = 'ann@bank.example'`); r != "owner" {
		t.Errorf("ann is %s", r)
	}
	if n := one[int](t, su, `SELECT count(*) FROM pqr.app_user WHERE email IN ('cy@bank.example', 'eve@gmail.example')`); n != 0 {
		t.Error("an inactive user or one outside the domains was provisioned")
	}
	if n := one[int](t, su, `SELECT drift_nights FROM pqr.dsync_directory WHERE tenant_id = $1`, tA); n != 0 {
		t.Errorf("the seed counted as drift: %d", n)
	}
	// Night one: nothing differs.
	if reps, err = j.Compare(ctx, CompareArgs{}); err != nil || reps[0].Differences != 0 {
		t.Fatalf("a second comparison found %+v %v", reps, err)
	}
	// Bob left the directory, ann left g-admin and cy (inactive) is no
	// longer listed; the events were lost. Four differences: bob, his
	// membership, ann's, cy's.
	f.users[dirA] = f.users[dirA][:1]
	withGroups(f.users[dirA][0], "g-all")
	now = now.Add(24 * time.Hour)
	if reps, err = j.Compare(ctx, CompareArgs{}); err != nil || reps[0].Differences != 4 || reps[0].Nights != 1 {
		t.Fatalf("night two: %+v %v", reps, err)
	}
	if r := one[string](t, su, `SELECT role FROM pqr.app_user WHERE email = 'ann@bank.example'`); r != "viewer" {
		t.Errorf("ann is still %s", r)
	}
	if one[bool](t, su, `SELECT removed_at IS NULL FROM pqr.app_user WHERE email = 'bob@bank.example'`) {
		t.Error("bob kept access")
	}
	// Night three, a difference again: two nights running.
	f.users[dirA] = append(f.users[dirA], withGroups(wuser(dirA, orgA, "dee", "active"), "g-risk"))
	now = now.Add(24 * time.Hour)
	if reps, err = j.Compare(ctx, CompareArgs{}); err != nil || reps[0].Nights != 2 {
		t.Fatalf("night three: %+v %v", reps, err)
	}
}

// TestSignInWithDirectory: with a directory linked, single sign-on signs in
// only the users it provisioned, with their role, whatever the claim says.
func TestSignInWithDirectory(t *testing.T) {
	su, app := setup(t)
	ctx := context.Background()
	if _, err := su.Exec(`INSERT INTO pqr.sso_connection (id, tenant_id, organization_id, role_groups) VALUES ('conn_1', $1, $2, '{"Admins": "owner"}')`, tA, orgA); err != nil {
		t.Fatal(err)
	}
	signin := func(email string, groups ...string) (string, bool) {
		var role string
		h := sha256.Sum256([]byte(email + time.Now().String()))
		err := tenancy.Tx(ctx, app, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			return tx.QueryRow(`SELECT role FROM pqr.sso_provision('conn_1', $1, $2, 'X', $3, $4)`, orgA, email, "{"+strings.Join(groups, ",")+"}", h[:]).Scan(&role)
		})
		return role, err == nil
	}
	if _, ok := signin("new@bank.example", "Admins"); ok {
		t.Error("sign-in provisioned someone the directory had not")
	}
	if _, err := su.Exec(`INSERT INTO pqr.app_user (email, tenant_id, role) VALUES ('val@bank.example', $1, 'viewer')`, tA); err != nil {
		t.Fatal(err)
	}
	if r, ok := signin("val@bank.example", "Admins"); !ok || r != "viewer" {
		t.Errorf("a claim's group changed the role: %q %v", r, ok)
	}
	// Unlinked: claims provision again.
	if _, err := su.Exec(`UPDATE pqr.dsync_directory SET state = 'off' WHERE tenant_id = $1`, tA); err != nil {
		t.Fatal(err)
	}
	if r, ok := signin("new@bank.example", "Admins"); !ok || r != "owner" {
		t.Errorf("without a directory: %q %v", r, ok)
	}
}

// TestMappings: only the three tenant roles; an owner mapping waits for a
// second owner, and only they can approve it; the reconciler refuses to
// grant a staff role whatever is stored.
func TestMappings(t *testing.T) {
	su, app := setup(t)
	ctx := context.Background()
	as := func(user string) tenancy.Principal {
		return tenancy.Principal{Tenant: tA, User: user, Role: tenancy.Owner, Actor: "user:" + user}
	}
	try := func(p tenancy.Principal, q string, args ...any) error {
		return tenancy.Tx(ctx, app, p, func(tx *sql.Tx) error {
			_, err := tx.Exec(q, args...)
			return err
		})
	}
	if err := try(as(ownerA), `INSERT INTO pqr.dsync_group_role (tenant_id, group_id, role, state, requested_by) VALUES ($1, 'g-sig', 'signer', 'active', $2)`, tA, ownerA); err == nil {
		t.Error("a group was mapped to the signer role")
	}
	if err := try(as(ownerA), `INSERT INTO pqr.dsync_group_role (tenant_id, group_id, role, state, requested_by) VALUES ($1, 'g-boss', 'owner', 'active', $2)`, tA, ownerA); err == nil {
		t.Error("an owner mapping went active without a second owner")
	}
	if err := try(as(ownerA), `INSERT INTO pqr.dsync_group_role (tenant_id, group_id, role, state, requested_by) VALUES ($1, 'g-boss', 'owner', 'pending', $2)`, tA, ownerA); err != nil {
		t.Fatal(err)
	}
	if err := try(as(ownerA), `UPDATE pqr.dsync_group_role SET state = 'active', approved_by = $2, approved_at = now() WHERE group_id = 'g-boss'`, tA, ownerA); err == nil {
		t.Error("the requester approved their own owner mapping")
	}
	if err := try(as(ownerA), `UPDATE pqr.dsync_group_role SET state = 'active', approved_by = $1, approved_at = now() WHERE group_id = 'g-boss'`, owner2); err == nil {
		t.Error("an owner recorded someone else's approval")
	}
	if err := try(as(owner2), `UPDATE pqr.dsync_group_role SET state = 'active', approved_by = $1, approved_at = now() WHERE group_id = 'g-boss'`, owner2); err != nil {
		t.Errorf("the second owner could not approve: %v", err)
	}
	// Changing an approved mapping's role to owner again waits again.
	if err := try(as(ownerA), `UPDATE pqr.dsync_group_role SET role = 'owner', requested_by = $1 WHERE group_id = 'g-risk'`, ownerA); err != nil {
		t.Fatal(err)
	}
	if s := one[string](t, su, `SELECT state FROM pqr.dsync_group_role WHERE group_id = 'g-risk'`); s != "pending" {
		t.Errorf("a mapping changed to owner is %s", s)
	}
	// Whatever is stored, the reconciler grants only tenant roles.
	if _, err := su.Exec(`ALTER TABLE pqr.dsync_group_role DROP CONSTRAINT dsync_group_role_role_check`); err != nil {
		t.Fatal(err)
	}
	if _, err := su.Exec(`INSERT INTO pqr.dsync_group_role (tenant_id, group_id, role, state, requested_by) VALUES ($1, 'g-staff', 'worker', 'active', $2)`, tA, ownerA); err != nil {
		t.Fatal(err)
	}
	err := tenancy.Tx(ctx, app, Principal(tA), func(tx *sql.Tx) error {
		_, err := Load(ctx, tx, tA)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "cannot be granted from a directory") {
		t.Errorf("a stored staff mapping loaded: %v", err)
	}
	err = tenancy.Tx(ctx, app, Principal(tA), func(tx *sql.Tx) error {
		_, err := tx.Exec(`SELECT pqr.dsync_provision('x@bank.example', 'X', 'signer')`)
		return err
	})
	if err == nil {
		t.Error("the database provisioned a staff role")
	}
	// Nobody else calls the provisioning functions.
	err = tenancy.Tx(ctx, app, as(ownerA), func(tx *sql.Tx) error {
		_, err := tx.Exec(`SELECT pqr.dsync_provision('x@bank.example', 'X', 'owner')`)
		return err
	})
	if err == nil {
		t.Error("an owner called dsync_provision")
	}
}
