package dirsync

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/tenancy"
)

// MassRemoval is when removals stop: more than a fifth of a tenant's users,
// and at least MassRemovalMin of them, losing access in one pass pauses
// removals until an owner applies them (plan, risk "Directory sync removes
// the wrong people"). A deleted directory still applies: it is unambiguous.
const MassRemovalMin = 3

// ErrNoDirectory: the tenant has not linked a directory.
var ErrNoDirectory = errors.New("dirsync: the tenant has no linked directory")

// Principal is who the directory's changes are recorded as.
func Principal(tenant string) tenancy.Principal {
	p := tenancy.ForTenant(tenant)
	p.Actor = "directory"
	return p
}

type appUser struct {
	ID, Email, Role string
	Removed         bool
}

type groupRow struct {
	Name    string
	Present bool
	Seen    time.Time
}

// Loaded is a tenant's directory as stored, with what it was at load so
// Save writes only what changed.
type Loaded struct {
	T         *Tenant
	Tenant    string
	Directory string
	Org       string
	State     string
	Paused    bool

	origSeen    map[string]time.Time
	origGroups  map[string]groupRow
	origUsers   map[string]Member
	origMembers map[[2]string]bool
	userID      map[string]string // directory user -> the tenant's user it provisioned
	users       map[string]appUser
	byEmail     map[string]string
	held        map[string]bool
}

// Load reads a tenant's directory mirror, as the worker for that tenant, and
// locks its directory row so passes for one tenant do not interleave.
func Load(ctx context.Context, tx *sql.Tx, tenant string) (*Loaded, error) {
	l := &Loaded{Tenant: tenant, origSeen: map[string]time.Time{}, origGroups: map[string]groupRow{}, origUsers: map[string]Member{},
		origMembers: map[[2]string]bool{}, userID: map[string]string{}, users: map[string]appUser{}, byEmail: map[string]string{}, held: map[string]bool{}}
	var paused sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT directory_id, organization_id, state, paused_at FROM pqr.dsync_directory WHERE tenant_id = $1 FOR UPDATE`, tenant).
		Scan(&l.Directory, &l.Org, &l.State, &paused)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoDirectory
	}
	if err != nil {
		return nil, err
	}
	l.Paused = paused.Valid
	var domains []string
	if err := scanAll(ctx, tx, `SELECT d FROM pqr.dsync_domains() d`, nil, func(rs *sql.Rows) error {
		var d string
		err := rs.Scan(&d)
		domains = append(domains, d)
		return err
	}); err != nil {
		return nil, err
	}
	gr := map[string]string{}
	if err := scanAll(ctx, tx, `SELECT group_id, role FROM pqr.dsync_group_role WHERE tenant_id = $1 AND state = 'active'`, []any{tenant}, func(rs *sql.Rows) error {
		var g, r string
		err := rs.Scan(&g, &r)
		gr[g] = r
		return err
	}); err != nil {
		return nil, err
	}
	if l.T, err = NewTenant(domains, gr); err != nil {
		return nil, err
	}
	t := l.T
	if err := scanAll(ctx, tx, `SELECT group_id, name, present, seen_at FROM pqr.dsync_group WHERE tenant_id = $1`, []any{tenant}, func(rs *sql.Rows) error {
		var id string
		var g groupRow
		if err := rs.Scan(&id, &g.Name, &g.Present, &g.Seen); err != nil {
			return err
		}
		g.Seen = g.Seen.UTC()
		l.origGroups[id] = g
		if g.Present {
			t.Groups[id] = g.Name
		}
		if !g.Seen.IsZero() {
			t.seen["g:"+id] = g.Seen
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := scanAll(ctx, tx, `SELECT dir_user_id, email, name, state, active, role, why, coalesce(user_id::text, ''), seen_at FROM pqr.dsync_user WHERE tenant_id = $1`,
		[]any{tenant}, func(rs *sql.Rows) error {
			m := &Member{}
			var uid string
			var seen time.Time
			if err := rs.Scan(&m.ID, &m.Email, &m.Name, &m.State, &m.Active, &m.Role, &m.Why, &uid, &seen); err != nil {
				return err
			}
			t.Users[m.ID] = m
			t.seen["u:"+m.ID] = seen.UTC()
			l.origUsers[m.ID] = *m
			if uid != "" {
				l.userID[m.ID] = uid
			}
			return nil
		}); err != nil {
		return nil, err
	}
	if err := scanAll(ctx, tx, `SELECT group_id, dir_user_id, member, seen_at FROM pqr.dsync_member WHERE tenant_id = $1`, []any{tenant}, func(rs *sql.Rows) error {
		var k [2]string
		var in bool
		var seen time.Time
		if err := rs.Scan(&k[0], &k[1], &in, &seen); err != nil {
			return err
		}
		t.members[k] = in
		l.origMembers[k] = in
		t.seen["m:"+k[0]+"/"+k[1]] = seen.UTC()
		return nil
	}); err != nil {
		return nil, err
	}
	for k, v := range t.seen {
		l.origSeen[k] = v
	}
	if err := scanAll(ctx, tx, `SELECT id::text, email, role, removed FROM pqr.dsync_users()`, nil, func(rs *sql.Rows) error {
		var u appUser
		if err := rs.Scan(&u.ID, &u.Email, &u.Role, &u.Removed); err != nil {
			return err
		}
		l.users[u.ID] = u
		l.byEmail[u.Email] = u.ID
		return nil
	}); err != nil {
		return nil, err
	}
	if err := scanAll(ctx, tx, `SELECT dir_user_id FROM pqr.dsync_hold WHERE tenant_id = $1`, []any{tenant}, func(rs *sql.Rows) error {
		var d string
		err := rs.Scan(&d)
		l.held[d] = true
		return err
	}); err != nil {
		return nil, err
	}
	return l, nil
}

// MarkDone loads which of these events were applied before.
func (l *Loaded) MarkDone(ctx context.Context, tx *sql.Tx, ids []string) error {
	return scanAll(ctx, tx, `SELECT event_id FROM pqr.dsync_event WHERE tenant_id = $1 AND event_id = ANY($2)`, []any{l.Tenant, pq.StringArray(ids)},
		func(rs *sql.Rows) error {
			var id string
			err := rs.Scan(&id)
			l.T.done[id] = true
			return err
		})
}

func scanAll(ctx context.Context, tx *sql.Tx, q string, args []any, f func(*sql.Rows) error) error {
	rs, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rs.Close()
	for rs.Next() {
		if err := f(rs); err != nil {
			return err
		}
	}
	return rs.Err()
}

// Report is what one pass changed.
type Report struct {
	Events      int      `json:"events"`
	Provisioned int      `json:"provisioned"` // users given access
	Changed     int      `json:"changed"`     // roles changed
	Removed     int      `json:"removed"`     // users who lost access
	Held        int      `json:"held"`        // removals held: the directory is paused
	Paused      bool     `json:"paused"`      // this pass paused the directory
	Lines       []string `json:"lines,omitempty"`
}

// SaveOptions say who made the change.
type SaveOptions struct {
	// Directory: the change came from the directory (events or the nightly
	// comparison), so a mass removal pauses. An owner's change to a mapping
	// applies as made.
	Directory bool
	Now       time.Time
}

type removal struct{ dir, uid, why string }

// Save writes what changed in the mirror and applies its effect on the
// tenant's users: access granted or changed through dsync_provision, and
// removals through dsync_remove (sessions end, personal keys are revoked),
// unless they are held.
func (l *Loaded) Save(ctx context.Context, tx *sql.Tx, o SaveOptions) (Report, error) {
	t := l.T
	rep := Report{Events: len(t.applied)}
	p := Principal(l.Tenant)
	audit := func(action, object, detail string) error {
		rep.Lines = append(rep.Lines, action+" "+object+" "+detail)
		return tenancy.Audit(ctx, tx, p, action, object, detail)
	}
	// The mirror: groups, users, memberships whose state or time changed.
	gids := map[string]bool{}
	for id := range t.Groups {
		gids[id] = true
	}
	for id := range l.origGroups {
		gids[id] = true
	}
	for k := range t.seen {
		if len(k) > 2 && k[:2] == "g:" {
			gids[k[2:]] = true
		}
	}
	for _, id := range sorted(gids) {
		name, present := t.Groups[id]
		o := l.origGroups[id]
		if !present {
			name = o.Name
		}
		seen := t.seen["g:"+id]
		if o.Name == name && o.Present == present && o.Seen.Equal(seen) {
			if _, existed := l.origGroups[id]; existed {
				continue
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.dsync_group (tenant_id, group_id, name, present, seen_at) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, group_id) DO UPDATE SET name = EXCLUDED.name, present = EXCLUDED.present, seen_at = EXCLUDED.seen_at`,
			l.Tenant, id, clip(name, 300), present, seen); err != nil {
			return rep, fmt.Errorf("dirsync: group %s: %w", id, err)
		}
	}
	for _, id := range t.userIDs() {
		m := t.Users[id]
		o, existed := l.origUsers[id]
		seen := t.seen["u:"+id]
		if existed && o.Email == m.Email && o.Name == m.Name && o.State == m.State && o.Active == m.Active && o.Role == m.Role && o.Why == m.Why &&
			l.origSeen["u:"+id].Equal(seen) {
			continue
		}
		state := m.State
		if state != "active" && state != "deleted" {
			state = "inactive"
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.dsync_user (tenant_id, dir_user_id, email, name, state, active, role, why, seen_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (tenant_id, dir_user_id) DO UPDATE SET email = EXCLUDED.email, name = EXCLUDED.name, state = EXCLUDED.state,
			  active = EXCLUDED.active, role = EXCLUDED.role, why = EXCLUDED.why, seen_at = EXCLUDED.seen_at`,
			l.Tenant, id, m.Email, clip(m.Name, 200), state, m.Active, m.Role, clip(m.Why, 200), seen); err != nil {
			return rep, fmt.Errorf("dirsync: user %s: %w", id, err)
		}
	}
	var mks [][2]string
	for k := range t.members {
		mks = append(mks, k)
	}
	sort.Slice(mks, func(i, j int) bool { return mks[i][0]+"/"+mks[i][1] < mks[j][0]+"/"+mks[j][1] })
	for _, k := range mks {
		key := "m:" + k[0] + "/" + k[1]
		in, seen := t.members[k], t.seen[key]
		if was, existed := l.origMembers[k]; existed && was == in && l.origSeen[key].Equal(seen) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.dsync_member (tenant_id, group_id, dir_user_id, member, seen_at) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, group_id, dir_user_id) DO UPDATE SET member = EXCLUDED.member, seen_at = EXCLUDED.seen_at`,
			l.Tenant, k[0], k[1], in, seen); err != nil {
			return rep, fmt.Errorf("dirsync: membership %v: %w", k, err)
		}
	}
	for _, e := range t.applied {
		if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.dsync_event (event_id, tenant_id, type) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
			e.ID, l.Tenant, clip(e.Type, 60)); err != nil {
			return rep, err
		}
	}

	// The effect on the tenant's users.
	active := 0
	for _, u := range l.users {
		if !u.Removed {
			active++
		}
	}
	var removals []removal
	for _, id := range t.userIDs() {
		m := t.Users[id]
		want := m.Access()
		uid := l.userID[id]
		if uid == "" && want != "" {
			uid = l.byEmail[m.Email] // a user the tenant already had: the directory takes them over
		}
		cur := ""
		if u, ok := l.users[uid]; ok && !u.Removed {
			cur = u.Role
			if u.Email != m.Email {
				// The address changed in the directory: the old user goes,
				// a user with the new address comes.
				removals = append(removals, removal{id, uid, "address changed in the directory"})
				uid, cur = l.byEmail[m.Email], ""
				if u2, ok := l.users[uid]; ok && !u2.Removed {
					cur = u2.Role
				}
			}
		}
		switch {
		case want != "" && want != cur:
			var newID string
			if err := tx.QueryRowContext(ctx, `SELECT pqr.dsync_provision($1, $2, $3)`, m.Email, m.Name, want).Scan(&newID); err != nil {
				return rep, fmt.Errorf("dirsync: provision %s: %w", m.Email, err)
			}
			action, detail := "dsync.provision", want
			if cur != "" {
				action, detail = "dsync.role", cur+" to "+want
				rep.Changed++
			} else {
				rep.Provisioned++
			}
			if err := audit(action, "user:"+newID, detail+" ("+m.Email+")"); err != nil {
				return rep, err
			}
			l.users[newID] = appUser{ID: newID, Email: m.Email, Role: want}
			l.byEmail[m.Email] = newID
			uid = newID
		case want == "" && cur != "":
			removals = append(removals, removal{id, uid, m.Why})
		}
		if uid != "" && uid != l.userID[id] {
			if _, err := tx.ExecContext(ctx, `UPDATE pqr.dsync_user SET user_id = $3 WHERE tenant_id = $1 AND dir_user_id = $2`, l.Tenant, id, uid); err != nil {
				return rep, err
			}
			l.userID[id] = uid
		}
		if want != "" && l.held[id] {
			// They have access again: nothing to hold.
			if _, err := tx.ExecContext(ctx, `DELETE FROM pqr.dsync_hold WHERE tenant_id = $1 AND dir_user_id = $2`, l.Tenant, id); err != nil {
				return rep, err
			}
			delete(l.held, id)
		}
	}
	hold := !t.Deleted && o.Directory && (l.Paused || (len(removals) >= MassRemovalMin && len(removals)*5 > active))
	for _, r := range removals {
		if hold {
			if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.dsync_hold (tenant_id, dir_user_id, user_id, why) VALUES ($1, $2, $3, $4)
				ON CONFLICT (tenant_id, dir_user_id) DO UPDATE SET user_id = EXCLUDED.user_id, why = EXCLUDED.why`, l.Tenant, r.dir, r.uid, clip(r.why, 200)); err != nil {
				return rep, err
			}
			l.held[r.dir] = true
			rep.Held++
			continue
		}
		var done bool
		if err := tx.QueryRowContext(ctx, `SELECT pqr.dsync_remove($1)`, r.uid).Scan(&done); err != nil {
			return rep, fmt.Errorf("dirsync: remove: %w", err)
		}
		if done {
			rep.Removed++
			if err := audit("dsync.deprovision", "user:"+r.uid, r.why+"; sessions ended, personal API keys revoked"); err != nil {
				return rep, err
			}
			u := l.users[r.uid]
			u.Removed = true
			l.users[r.uid] = u
		}
		if l.held[r.dir] {
			if _, err := tx.ExecContext(ctx, `DELETE FROM pqr.dsync_hold WHERE tenant_id = $1 AND dir_user_id = $2`, l.Tenant, r.dir); err != nil {
				return rep, err
			}
			delete(l.held, r.dir)
		}
	}
	if hold && !l.Paused && rep.Held > 0 {
		rep.Paused = true
		l.Paused = true
		if _, err := tx.ExecContext(ctx, `UPDATE pqr.dsync_directory SET paused_at = $2 WHERE tenant_id = $1`, l.Tenant, o.now()); err != nil {
			return rep, err
		}
		if err := audit("dsync.pause", "directory:"+l.Directory, fmt.Sprintf("%d of %d users would lose access at once; removals held until an owner applies them", rep.Held, active)); err != nil {
			return rep, err
		}
	}
	if t.Deleted && l.State != "deleted" {
		if _, err := tx.ExecContext(ctx, `UPDATE pqr.dsync_directory SET state = 'deleted', paused_at = NULL WHERE tenant_id = $1`, l.Tenant); err != nil {
			return rep, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM pqr.dsync_hold WHERE tenant_id = $1`, l.Tenant); err != nil {
			return rep, err
		}
		if err := audit("dsync.directory_deleted", "directory:"+l.Directory, "every user it provisioned was removed"); err != nil {
			return rep, err
		}
		l.State = "deleted"
	}
	if len(t.applied) > 0 {
		last := t.applied[0].CreatedAt
		for _, e := range t.applied {
			if e.CreatedAt.After(last) {
				last = e.CreatedAt
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE pqr.dsync_directory SET last_event_at = greatest(coalesce(last_event_at, $2), $2) WHERE tenant_id = $1`,
			l.Tenant, last); err != nil {
			return rep, err
		}
	}
	t.applied = nil
	return rep, nil
}

func (o SaveOptions) now() time.Time {
	if o.Now.IsZero() {
		return time.Now()
	}
	return o.Now
}

func sorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// Held is one removal held while a directory is paused.
type Held struct {
	DirUser, User, Email, Why string
	At                        time.Time
}

// Release ends a pause, as an owner: with apply, the held removals that the
// mirror still calls for are carried out (those who regained access since
// are skipped); without, they are dropped and the users keep their access
// until the directory removes them again.
func Release(ctx context.Context, tx *sql.Tx, owner tenancy.Principal, apply bool) (int, error) {
	type h struct{ dir, uid, why string }
	var hs []h
	err := scanAll(ctx, tx, `SELECT h.dir_user_id, h.user_id::text, h.why FROM pqr.dsync_hold h
		JOIN pqr.dsync_user u ON u.tenant_id = h.tenant_id AND u.dir_user_id = h.dir_user_id
		WHERE h.tenant_id = $1 AND NOT (u.active AND u.role <> '') ORDER BY h.dir_user_id`, []any{owner.Tenant}, func(rs *sql.Rows) error {
		var x h
		err := rs.Scan(&x.dir, &x.uid, &x.why)
		hs = append(hs, x)
		return err
	})
	if err != nil {
		return 0, err
	}
	n := 0
	if apply {
		for _, x := range hs {
			res, err := tx.ExecContext(ctx, `UPDATE pqr.app_user SET removed_at = now() WHERE id = $1 AND tenant_id = $2 AND removed_at IS NULL`, x.uid, owner.Tenant)
			if err != nil {
				return n, err
			}
			if k, _ := res.RowsAffected(); k == 1 {
				n++
				if err := tenancy.Audit(ctx, tx, owner, "dsync.deprovision", "user:"+x.uid, x.why+"; held removal applied by an owner"); err != nil {
					return n, err
				}
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM pqr.dsync_hold WHERE tenant_id = $1`, owner.Tenant); err != nil {
		return n, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE pqr.dsync_directory SET paused_at = NULL WHERE tenant_id = $1`, owner.Tenant); err != nil {
		return n, err
	}
	what := "resumed; held removals dropped"
	if apply {
		what = fmt.Sprintf("resumed; %d held removals applied", n)
	}
	return n, tenancy.Audit(ctx, tx, owner, "dsync.resume", "directory", what)
}
