package app

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/profileadmin"
	"github.com/paymanprime/rating_pqc/score"
)

// Custom profiles (Stage 6 plan, "Enterprise tier: custom profiles"): an
// owner starts from a published profile, changes levels, and saves; the
// rules and the upgrade check run on every save; a version with no errors
// and acknowledged warnings is previewed on the tenant's own portfolio by
// the worker; a second owner approves it, and it becomes the tenant's
// profile. Every role of the tenant can read the profiles and download a
// file; nobody outside the tenant can.
func (s *Server) profileRoutes() []Route {
	return []Route{
		{"GET", "/app/settings/profiles", BuyerRead, "profiles", s.profiles},
		{"POST", "/app/settings/profiles", OwnerOnly, "profiles", s.profileSave},
		{"GET", "/app/settings/profiles/{id}", BuyerRead, "profiles", s.profileShow},
		{"GET", "/app/settings/profiles/{id}/file", BuyerRead, "profiles", s.profileFile},
		{"POST", "/app/settings/profiles/{id}/approve", OwnerOnly, "profiles", s.profileApprove},
	}
}

type profileRow struct {
	ID, Name, Short, Version, Base, BaseName, Hash, State, Author string
	Created, Updated                                              time.Time
	Previewed, Activated                                          sql.NullTime
	Approver                                                      sql.NullString
	Problems                                                      []profileadmin.ProblemJSON
	Preview                                                       *profileadmin.Preview
	Body                                                          string
	Acked                                                         bool
}

type profilesPage struct {
	Rows    []profileRow
	Bases   []string
	Current string
	// The editor: a new profile from a base, or a draft or ready version.
	Edit *profileRow
	Text string
}

func (s *Server) profiles(c *Call) error {
	p := profilesPage{Bases: score.ProfileNames()}
	base := c.R.URL.Query().Get("base")
	err := c.Tx(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT profile FROM pqr.tenant WHERE id = $1`, c.P.Tenant).Scan(&p.Current); err != nil {
			return err
		}
		var err error
		p.Rows, err = loadProfiles(tx, c.P.Tenant, "")
		return err
	})
	if err != nil {
		return err
	}
	if base != "" && c.P.Role == "owner" {
		bp, err := score.LookupProfile(base)
		if err != nil || score.Superseded[base] != "" {
			return Bad("Start from one of the published profiles.")
		}
		b, err := profileadmin.Body(bp)
		if err != nil {
			return err
		}
		p.Edit, p.Text = &profileRow{Base: bp.Name}, string(b)
	}
	return c.render("profiles", "Custom profiles", p)
}

func loadProfiles(tx *sql.Tx, tenant, id string) ([]profileRow, error) {
	rs, err := tx.Query(`SELECT id::text, name, version, base, hash, state, created_by::text, created_at, updated_at, previewed_at, activated_at,
		approved_by::text, problems, preview, body, acked_by IS NOT NULL
		FROM pqr.custom_profile WHERE tenant_id = $1 AND ($2 = '' OR id::text = $2) ORDER BY name, created_at DESC`, tenant, id)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []profileRow
	for rs.Next() {
		var r profileRow
		var probs, preview, body []byte
		if err := rs.Scan(&r.ID, &r.Name, &r.Version, &r.Base, &r.Hash, &r.State, &r.Author, &r.Created, &r.Updated, &r.Previewed,
			&r.Activated, &r.Approver, &probs, &preview, &body, &r.Acked); err != nil {
			return nil, err
		}
		r.Short = profileadmin.Short(r.Name)
		r.BaseName, _, _ = strings.Cut(r.Base, "@")
		_ = json.Unmarshal(probs, &r.Problems)
		if len(preview) > 0 {
			var pv profileadmin.Preview
			if json.Unmarshal(preview, &pv) == nil {
				r.Preview = &pv
			}
		}
		var pretty map[string]any
		if json.Unmarshal(body, &pretty) == nil {
			b, _ := json.MarshalIndent(pretty, "", "  ")
			r.Body = string(b)
		}
		out = append(out, r)
	}
	return out, rs.Err()
}

func (s *Server) profileSave(c *Call) error {
	short := strings.TrimSpace(c.R.PostFormValue("name"))
	base := c.R.PostFormValue("base")
	text := c.R.PostFormValue("body")
	if len(text) > 60000 {
		return Bad("The profile is too long.")
	}
	var saved *profileadmin.Saved
	err := c.Tx(func(tx *sql.Tx) error {
		m := score.Method11()
		if s.ProfileMethod != nil {
			var err error
			if m, err = s.ProfileMethod(c.R.Context(), tx, c.P.Tenant, s.now()); err != nil {
				return err
			}
		}
		var err error
		saved, err = profileadmin.Save(c.R.Context(), tx, c.P, profileadmin.Draft{Short: short, Base: base, Body: []byte(text),
			Ack: c.R.PostFormValue("ack") == "on"}, m)
		return err
	})
	if err != nil {
		var ue *userError
		if errors.As(err, &ue) {
			return err
		}
		if strings.HasPrefix(err.Error(), "profileadmin:") || strings.HasPrefix(err.Error(), "profile:") || strings.Contains(err.Error(), "a profile's name") {
			return Bad("%s", strings.TrimPrefix(err.Error(), "profileadmin: "))
		}
		return err
	}
	msg := "Saved as version " + saved.Version + ". "
	switch saved.State {
	case "ready":
		msg += "It passed both checks; the preview on your portfolio runs now. A second owner approves it."
	default:
		msg += "It cannot be approved yet: see the problems below."
	}
	return c.redirect("/app/settings/profiles/"+saved.ID, msg)
}

type profilePage struct {
	P          profileRow
	CanApprove bool
	Why        string
	Editable   bool
	Bases      []string
}

func (s *Server) profileShow(c *Call) error {
	id := c.R.PathValue("id")
	var rows []profileRow
	if err := c.Tx(func(tx *sql.Tx) error {
		var err error
		rows, err = loadProfiles(tx, c.P.Tenant, id)
		return err
	}); err != nil || len(rows) == 0 {
		if err != nil && !strings.Contains(err.Error(), "invalid input syntax") {
			return err
		}
		return ErrNotFound
	}
	p := profilePage{P: rows[0], Bases: score.ProfileNames()}
	p.Editable = c.P.Role == "owner" && (p.P.State == "draft" || p.P.State == "ready")
	switch {
	case c.P.Role != "owner":
		p.Why = "Only an owner approves a profile."
	case p.P.State != "ready":
		p.Why = "Only a version with no errors and acknowledged warnings can be approved."
	case p.P.Preview == nil:
		p.Why = "The preview on your portfolio has not run yet; reload in a moment."
	case p.P.Author == c.P.User:
		p.Why = "You saved this version: a second owner approves it."
	default:
		p.CanApprove = true
	}
	return c.render("profile", "Custom profile "+p.P.Short, p)
}

func (s *Server) profileFile(c *Call) error {
	id := c.R.PathValue("id")
	var name, version string
	var body []byte
	err := c.Tx(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT name, version, body FROM pqr.custom_profile WHERE tenant_id = $1 AND id::text = $2`, c.P.Tenant, id).
			Scan(&name, &version, &body)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	// The stored file as it is: its hash is the one ratings carry.
	var out bytes.Buffer
	if err := json.Indent(&out, body, "", "  "); err != nil {
		return err
	}
	c.W.Header().Set("Content-Type", "application/json")
	c.W.Header().Set("Content-Disposition", `attachment; filename="`+profileadmin.Short(name)+"-"+version+`.json"`)
	c.W.WriteHeader(http.StatusOK)
	out.WriteByte('\n')
	_, _ = c.W.Write(out.Bytes())
	return nil
}

func (s *Server) profileApprove(c *Call) error {
	id := c.R.PathValue("id")
	var label string
	err := c.Tx(func(tx *sql.Tx) error {
		var err error
		label, err = profileadmin.Approve(c.R.Context(), tx, c.P, id, s.RescoreTenant)
		return err
	})
	if errors.Is(err, profileadmin.ErrNotApprovable) {
		return Bad("%s", strings.TrimPrefix(err.Error(), "profileadmin: "))
	}
	if err != nil {
		return err
	}
	return c.redirect("/app/settings/profiles/"+id, label+" is now your profile. Every supplier is re-scored under it within hours.")
}
