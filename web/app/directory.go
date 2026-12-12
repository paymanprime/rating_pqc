package app

import (
	"database/sql"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/dirsync"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Directory sync (Stage 6 plan, "Enterprise tier: directory sync"; T-2): an
// owner links the directory the organisation's identity provider
// provisions through the broker, and maps its groups to roles. From then
// on the directory is the source of truth: people are added, changed and
// removed there, within five minutes here, and single sign-on stops
// provisioning from claims. Mapping a group to owner needs a second
// owner's approval. Staff roles cannot be mapped.
func (s *Server) directoryRoutes() []Route {
	return []Route{
		{"GET", "/app/settings/directory", OwnerOnly, "dsync", s.directoryPage},
		{"POST", "/app/settings/directory/link", OwnerOnly, "dsync", s.directoryLink},
		{"POST", "/app/settings/directory/unlink", OwnerOnly, "dsync", s.directoryUnlink},
		{"POST", "/app/settings/directory/groups/{gid}", OwnerOnly, "dsync", s.directoryMap},
		{"POST", "/app/settings/directory/groups/{gid}/approve", OwnerOnly, "dsync", s.directoryApprove},
		{"POST", "/app/settings/directory/resume", OwnerOnly, "dsync", s.directoryResume},
	}
}

type dirRow struct {
	ID, Org, Name, Provider, State string
	LinkedAt                       time.Time
	LastEvent, Paused, Checked     sql.NullTime
	DriftLast, DriftNights         int
}

type dirGroup struct {
	ID, Name, Role, State string
	Members               int
	Requester, Approver   string
	Mine                  bool // the viewer requested it: someone else approves
}

type dirHeld struct {
	Email, Why string
	At         time.Time
}

type dirLocal struct{ Email, Role string }

type directoryPage struct {
	Dir     *dirRow
	Groups  []dirGroup
	Roles   map[string]int
	Held    []dirHeld
	Local   []dirLocal
	Linking bool // the broker is configured, so a directory can be linked
	Conns   int  // the tenant's single sign-on connections
}

func (s *Server) directoryPage(c *Call) error {
	p := directoryPage{Roles: map[string]int{}, Linking: s.Directory != nil}
	err := c.Tx(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT count(*) FROM pqr.sso_connection WHERE tenant_id = $1 AND disabled_at IS NULL`, c.P.Tenant).Scan(&p.Conns); err != nil {
			return err
		}
		var d dirRow
		err := tx.QueryRow(`SELECT directory_id, organization_id, name, provider, state, linked_at, last_event_at, paused_at, drift_checked_at, drift_last, drift_nights
			FROM pqr.dsync_directory WHERE tenant_id = $1`, c.P.Tenant).
			Scan(&d.ID, &d.Org, &d.Name, &d.Provider, &d.State, &d.LinkedAt, &d.LastEvent, &d.Paused, &d.Checked, &d.DriftLast, &d.DriftNights)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		p.Dir = &d
		rs, err := tx.Query(`SELECT g.group_id, g.name, coalesce(r.role, ''), coalesce(r.state, ''),
			  (SELECT count(*) FROM pqr.dsync_member m JOIN pqr.dsync_user u ON u.tenant_id = m.tenant_id AND u.dir_user_id = m.dir_user_id
			    WHERE m.tenant_id = g.tenant_id AND m.group_id = g.group_id AND m.member AND u.active),
			  coalesce(rq.email, ''), coalesce(ap.email, ''), coalesce(r.requested_by = $2, false)
			FROM pqr.dsync_group g LEFT JOIN pqr.dsync_group_role r ON r.tenant_id = g.tenant_id AND r.group_id = g.group_id
			LEFT JOIN pqr.app_user rq ON rq.id = r.requested_by LEFT JOIN pqr.app_user ap ON ap.id = r.approved_by
			WHERE g.tenant_id = $1 AND g.present ORDER BY g.name, g.group_id`, c.P.Tenant, c.P.User)
		if err != nil {
			return err
		}
		for rs.Next() {
			var g dirGroup
			if err := rs.Scan(&g.ID, &g.Name, &g.Role, &g.State, &g.Members, &g.Requester, &g.Approver, &g.Mine); err != nil {
				rs.Close()
				return err
			}
			p.Groups = append(p.Groups, g)
		}
		rs.Close()
		rs, err = tx.Query(`SELECT role, count(*) FROM pqr.dsync_user WHERE tenant_id = $1 AND active AND role <> '' GROUP BY role`, c.P.Tenant)
		if err != nil {
			return err
		}
		for rs.Next() {
			var r string
			var n int
			if err := rs.Scan(&r, &n); err != nil {
				rs.Close()
				return err
			}
			p.Roles[r] = n
		}
		rs.Close()
		rs, err = tx.Query(`SELECT u.email, h.why, h.held_at FROM pqr.dsync_hold h JOIN pqr.dsync_user u ON u.tenant_id = h.tenant_id AND u.dir_user_id = h.dir_user_id
			WHERE h.tenant_id = $1 ORDER BY u.email`, c.P.Tenant)
		if err != nil {
			return err
		}
		for rs.Next() {
			var h dirHeld
			if err := rs.Scan(&h.Email, &h.Why, &h.At); err != nil {
				rs.Close()
				return err
			}
			p.Held = append(p.Held, h)
		}
		rs.Close()
		rs, err = tx.Query(`SELECT a.email, a.role FROM pqr.app_user a WHERE a.tenant_id = $1 AND a.removed_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM pqr.dsync_user u WHERE u.tenant_id = a.tenant_id AND u.user_id = a.id) ORDER BY a.email`, c.P.Tenant)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var l dirLocal
			if err := rs.Scan(&l.Email, &l.Role); err != nil {
				return err
			}
			p.Local = append(p.Local, l)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	return c.render("directory", "Directory sync", p)
}

// directoryLink links the directory of the organisation the tenant's single
// sign-on connection belongs to: the owner never types an identifier, so a
// tenant can only link its own organisation's directory. The first listing
// seeds the mirror at once.
func (s *Server) directoryLink(c *Call) error {
	if s.Directory == nil {
		return Bad("Directory sync is not available just now.")
	}
	var orgs []string
	err := c.Tx(func(tx *sql.Tx) error {
		rs, err := tx.Query(`SELECT DISTINCT organization_id FROM pqr.sso_connection WHERE tenant_id = $1 AND disabled_at IS NULL ORDER BY 1`, c.P.Tenant)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var o string
			if err := rs.Scan(&o); err != nil {
				return err
			}
			orgs = append(orgs, o)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	if len(orgs) == 0 {
		return Bad("Set up single sign-on first: the directory is linked through the same organisation at the broker.")
	}
	want := c.R.PostFormValue("directory")
	var found []dirsync.Directory
	for _, o := range orgs {
		ds, err := s.Directory.Directories(c.R.Context(), o)
		if err != nil {
			s.Log.Warn("dsync: listing directories", "err", err)
			return Bad("We could not reach the directory service just now. Try again in a few minutes.")
		}
		for _, d := range ds {
			if d.Org == o && d.State == "active" && (want == "" || d.ID == want) {
				found = append(found, d)
			}
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].ID < found[j].ID })
	switch {
	case len(found) == 0:
		return Bad("Your organisation has no active directory at the broker yet. Set one up in the broker's admin portal (your account team sends the link), then link it here.")
	case len(found) > 1:
		return Bad("Your organisation has %d directories; we link one. Ask your account team which, or remove the others at the broker.", len(found))
	}
	d := found[0]
	now := s.now()
	err = c.Tx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO pqr.dsync_directory (tenant_id, directory_id, organization_id, name, provider, linked_by, linked_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (tenant_id) DO UPDATE SET directory_id = EXCLUDED.directory_id, organization_id = EXCLUDED.organization_id, name = EXCLUDED.name,
			  provider = EXCLUDED.provider, state = 'active', linked_by = EXCLUDED.linked_by, linked_at = EXCLUDED.linked_at, paused_at = NULL`,
			c.P.Tenant, d.ID, d.Org, clip(d.Name, 200), clip(d.Type, 100), c.P.User, now)
		if err != nil {
			var pe *pq.Error
			if errors.As(err, &pe) && pe.Code == "23505" {
				return Bad("That directory is linked to another organisation here. Ask your account team.")
			}
			return err
		}
		if err := tenancy.Audit(c.R.Context(), tx, c.P, "dsync.link", "directory:"+d.ID, d.Name); err != nil {
			return err
		}
		return dirsync.QueueSeed(c.R.Context(), tx, c.P.Tenant, now)
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/settings/directory", "Linked. Your directory's people and groups appear within a few minutes; map its groups to roles to give them access.")
}

// directoryUnlink stops applying the directory: people keep the access they
// have, and single sign-on provisions from claims again.
func (s *Server) directoryUnlink(c *Call) error {
	err := c.Tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE pqr.dsync_directory SET state = 'off', paused_at = NULL WHERE tenant_id = $1 AND state = 'active'`, c.P.Tenant)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return Bad("No directory is linked.")
		}
		if _, err := tx.Exec(`DELETE FROM pqr.dsync_hold WHERE tenant_id = $1`, c.P.Tenant); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "dsync.unlink", "directory", "users keep their access; single sign-on provisions from claims again")
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/settings/directory", "Unlinked. People keep the access they have; manage them on the users page.")
}

var groupIDRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,100}$`)

// directoryMap sets the role a group grants. Viewer and analyst apply at
// once; owner waits for another owner. Anything else is refused: staff
// roles never come from a directory.
func (s *Server) directoryMap(c *Call) error {
	g, role := c.R.PathValue("gid"), c.R.PostFormValue("role")
	if !groupIDRE.MatchString(g) {
		return ErrNotFound
	}
	if role != "" && !dirsync.TenantRole(role) {
		return Bad("A group can grant viewer, analyst or owner. Staff roles cannot come from a directory.")
	}
	notice := "Saved. The group's members have the role now."
	err := c.Tx(func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM pqr.dsync_group WHERE tenant_id = $1 AND group_id = $2 AND present)`, c.P.Tenant, g).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		var err error
		switch {
		case role == "":
			_, err = tx.Exec(`DELETE FROM pqr.dsync_group_role WHERE tenant_id = $1 AND group_id = $2`, c.P.Tenant, g)
			notice = "Saved. The group grants no role now."
		case role == "owner":
			_, err = tx.Exec(`INSERT INTO pqr.dsync_group_role (tenant_id, group_id, role, state, requested_by) VALUES ($1, $2, 'owner', 'pending', $3)
				ON CONFLICT (tenant_id, group_id) DO UPDATE SET role = 'owner', state = 'pending', requested_by = $3, requested_at = now(),
				  approved_by = NULL, approved_at = NULL`, c.P.Tenant, g, c.P.User)
			notice = "Saved. Another owner must approve before the group's members become owners."
		default:
			_, err = tx.Exec(`INSERT INTO pqr.dsync_group_role (tenant_id, group_id, role, state, requested_by) VALUES ($1, $2, $3, 'active', $4)
				ON CONFLICT (tenant_id, group_id) DO UPDATE SET role = $3, state = 'active', requested_by = $4, requested_at = now(),
				  approved_by = NULL, approved_at = NULL`, c.P.Tenant, g, role, c.P.User)
		}
		if err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "dsync.map", "group:"+g, orNone(role))
	})
	if err != nil {
		return err
	}
	if err := s.directoryRecompute(c); err != nil {
		return err
	}
	return c.redirect("/app/settings/directory", notice)
}

func (s *Server) directoryApprove(c *Call) error {
	g := c.R.PathValue("gid")
	if !groupIDRE.MatchString(g) {
		return ErrNotFound
	}
	err := c.Tx(func(tx *sql.Tx) error {
		var by string
		err := tx.QueryRow(`SELECT requested_by::text FROM pqr.dsync_group_role WHERE tenant_id = $1 AND group_id = $2 AND state = 'pending'`, c.P.Tenant, g).Scan(&by)
		if errors.Is(err, sql.ErrNoRows) {
			return Bad("Nothing to approve for that group.")
		}
		if err != nil {
			return err
		}
		if by == c.P.User {
			return Bad("Another owner approves a group you mapped to owner.")
		}
		if _, err := tx.Exec(`UPDATE pqr.dsync_group_role SET state = 'active', approved_by = $3, approved_at = now() WHERE tenant_id = $1 AND group_id = $2`,
			c.P.Tenant, g, c.P.User); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "dsync.approve", "group:"+g, "owner")
	})
	if err != nil {
		return err
	}
	if err := s.directoryRecompute(c); err != nil {
		return err
	}
	return c.redirect("/app/settings/directory", "Approved. The group's members are owners now.")
}

// directoryRecompute applies a mapping change to every member at once, as
// the directory's principal: an owner's change applies as made, without
// the mass-removal pause.
func (s *Server) directoryRecompute(c *Call) error {
	return tenancy.Tx(c.R.Context(), s.DB, dirsync.Principal(c.P.Tenant), func(tx *sql.Tx) error {
		l, err := dirsync.Load(c.R.Context(), tx, c.P.Tenant)
		if errors.Is(err, dirsync.ErrNoDirectory) {
			return nil
		}
		if err != nil {
			return err
		}
		if l.State != "active" {
			return nil
		}
		l.T.RecomputeAll()
		_, err = l.Save(c.R.Context(), tx, dirsync.SaveOptions{Now: s.now()})
		return err
	})
}

// directoryResume applies the held removals and ends the pause.
func (s *Server) directoryResume(c *Call) error {
	var n int
	err := c.Tx(func(tx *sql.Tx) error {
		var err error
		n, err = dirsync.Release(c.R.Context(), tx, c.P, true)
		return err
	})
	if err != nil {
		return err
	}
	return c.redirect("/app/settings/directory", "Resumed: "+plural(n, "held removal")+" applied.")
}

// directoryManaged reports whether the tenant's directory manages its users,
// and whether it provisioned this one (empty: any user).
func directoryManaged(tx *sql.Tx, tenant, user string) (bool, error) {
	var on bool
	err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM pqr.dsync_directory d WHERE d.tenant_id = $1 AND d.state = 'active'
		AND ($2 = '' OR EXISTS (SELECT 1 FROM pqr.dsync_user u WHERE u.tenant_id = d.tenant_id AND u.user_id::text = $2)))`, tenant, user).Scan(&on)
	return on, err
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func plural(n int, what string) string {
	s := strings.TrimSpace(what)
	if n == 1 {
		return "1 " + s
	}
	return strconv.Itoa(n) + " " + s + "s"
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
