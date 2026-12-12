package dirsync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Broker reads the SSO broker's Directory Sync (WorkOS): its Events API,
// read with a cursor we keep, and its directory listings, for linking and
// for the nightly comparison. It authenticates with the API key that single
// sign-on already uses.
type Broker struct {
	API    string // https://api.workos.com
	Key    string
	Client *http.Client
}

// EventTypes are the events the reconciler applies.
var EventTypes = []string{
	"dsync.activated", "dsync.deleted",
	"dsync.user.created", "dsync.user.updated", "dsync.user.deleted",
	"dsync.group.created", "dsync.group.updated", "dsync.group.deleted",
	"dsync.group.user_added", "dsync.group.user_removed",
}

// PageSize is the most events one request returns (the Events API's limit).
const PageSize = 100

func (b *Broker) api() string {
	if b.API != "" {
		return strings.TrimSuffix(b.API, "/")
	}
	return "https://api.workos.com"
}

func (b *Broker) get(ctx context.Context, path string, q url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.api()+path+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+b.Key)
	req.Header.Set("Accept", "application/json")
	c := b.Client
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("dirsync: %s: HTTP %d", path, resp.StatusCode)
	}
	return json.Unmarshal(body, out)
}

// Events returns the events after the cursor, oldest first, at most one
// page, and the cursor to read from next (the last event's ID, or the same
// cursor when there are none).
func (b *Broker) Events(ctx context.Context, after string) ([]Event, string, error) {
	q := url.Values{"events": {strings.Join(EventTypes, ",")}, "limit": {strconv.Itoa(PageSize)}, "order": {"asc"}}
	if after != "" {
		q.Set("after", after)
	}
	var page struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := b.get(ctx, "/events", q, &page); err != nil {
		return nil, after, err
	}
	out := make([]Event, 0, len(page.Data))
	next := after
	for _, raw := range page.Data {
		e, err := ParseEvent(raw)
		if err != nil {
			// The cursor still moves past it: an event we cannot read is
			// logged by the caller, never retried forever.
			out = append(out, Event{ID: e.ID, Type: "malformed: " + err.Error()})
		} else {
			out = append(out, e)
		}
		if e.ID != "" {
			next = e.ID
		}
	}
	return out, next, nil
}

type wireUser struct {
	ID        string `json:"id"`
	Directory string `json:"directory_id"`
	Org       string `json:"organization_id"`
	Email     string `json:"email"`
	Emails    []struct {
		Primary bool   `json:"primary"`
		Value   string `json:"value"`
	} `json:"emails"`
	FirstName string      `json:"first_name"`
	LastName  string      `json:"last_name"`
	State     string      `json:"state"`
	Groups    []wireGroup `json:"groups"`
}

type wireGroup struct {
	ID        string `json:"id"`
	Directory string `json:"directory_id"`
	Org       string `json:"organization_id"`
	Name      string `json:"name"`
}

func (w wireUser) user() *User {
	email := w.Email
	if email == "" {
		for _, e := range w.Emails {
			if e.Primary || email == "" {
				email = e.Value
			}
		}
	}
	return &User{ID: w.ID, Email: strings.ToLower(strings.TrimSpace(email)), Name: strings.TrimSpace(w.FirstName + " " + w.LastName), State: w.State}
}

// ParseEvent reads one event of the Events API. Whatever it is given, it
// returns an event or an error, never panics; the event's ID is set when it
// could be read, so the caller can record what it skipped.
func ParseEvent(raw []byte) (Event, error) {
	var w struct {
		ID        string          `json:"id"`
		Event     string          `json:"event"`
		CreatedAt string          `json:"created_at"`
		Data      json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return Event{}, err
	}
	e := Event{ID: w.ID, Type: w.Event}
	if w.ID == "" || len(w.ID) > 100 {
		return e, errors.New("an event without a usable ID")
	}
	at, err := time.Parse(time.RFC3339Nano, w.CreatedAt)
	if err != nil {
		return e, errors.New("an event without a time")
	}
	e.CreatedAt = at
	switch {
	case w.Event == "dsync.activated" || w.Event == "dsync.deleted":
		var d struct {
			ID  string `json:"id"`
			Org string `json:"organization_id"`
		}
		if err := json.Unmarshal(w.Data, &d); err != nil {
			return e, err
		}
		e.Directory, e.Org = d.ID, d.Org
	case strings.HasPrefix(w.Event, "dsync.user."):
		var u wireUser
		if err := json.Unmarshal(w.Data, &u); err != nil {
			return e, err
		}
		e.Directory, e.Org, e.User = u.Directory, u.Org, u.user()
		if u.ID == "" {
			return e, errors.New("a user event without a user")
		}
	case w.Event == "dsync.group.user_added" || w.Event == "dsync.group.user_removed":
		var m struct {
			Directory string    `json:"directory_id"`
			User      wireUser  `json:"user"`
			Group     wireGroup `json:"group"`
		}
		if err := json.Unmarshal(w.Data, &m); err != nil {
			return e, err
		}
		e.Directory, e.Org = m.Directory, m.Group.Org
		if e.Directory == "" {
			e.Directory = m.Group.Directory
		}
		if e.Org == "" {
			e.Org = m.User.Org
		}
		e.User, e.Group = m.User.user(), &Group{ID: m.Group.ID, Name: m.Group.Name}
		if m.User.ID == "" || m.Group.ID == "" {
			return e, errors.New("a membership event without its user or group")
		}
	case strings.HasPrefix(w.Event, "dsync.group."):
		var g wireGroup
		if err := json.Unmarshal(w.Data, &g); err != nil {
			return e, err
		}
		e.Directory, e.Org, e.Group = g.Directory, g.Org, &Group{ID: g.ID, Name: g.Name}
		if g.ID == "" {
			return e, errors.New("a group event without a group")
		}
	default:
		return e, errors.New("an event the reconciler does not apply: " + w.Event)
	}
	if e.Directory == "" {
		return e, errors.New("an event without its directory")
	}
	return e, nil
}

// Directory is one of an organization's directories at the broker.
type Directory struct {
	ID    string `json:"id"`
	Org   string `json:"organization_id"`
	Name  string `json:"name"`
	Type  string `json:"type"`  // okta scim v2.0, azure scim v2.0, ...
	State string `json:"state"` // active, ...
}

// Directories lists an organization's directories: the owner links one of
// these, so a tenant can only link its own organization's.
func (b *Broker) Directories(ctx context.Context, org string) ([]Directory, error) {
	var page struct {
		Data []Directory `json:"data"`
	}
	if err := b.get(ctx, "/directories", url.Values{"organization_id": {org}, "limit": {"100"}}, &page); err != nil {
		return nil, err
	}
	return page.Data, nil
}

// Listing is a directory as the broker lists it now.
type Listing struct {
	Users  []*User
	Groups []Group
	Member map[[2]string]bool // (group, user)
}

// List reads a directory's users (with their groups) and groups, every
// page, for the nightly comparison.
func (b *Broker) List(ctx context.Context, directory string) (*Listing, error) {
	l := &Listing{Member: map[[2]string]bool{}}
	after := ""
	for page := 0; page < 10000; page++ {
		var p struct {
			Data []wireUser `json:"data"`
			Meta struct {
				After *string `json:"after"`
			} `json:"list_metadata"`
		}
		q := url.Values{"directory": {directory}, "limit": {"100"}}
		if after != "" {
			q.Set("after", after)
		}
		if err := b.get(ctx, "/directory_users", q, &p); err != nil {
			return nil, err
		}
		for _, w := range p.Data {
			l.Users = append(l.Users, w.user())
			for _, g := range w.Groups {
				l.Member[[2]string{g.ID, w.ID}] = true
			}
		}
		if p.Meta.After == nil || *p.Meta.After == "" {
			break
		}
		after = *p.Meta.After
	}
	after = ""
	for page := 0; page < 10000; page++ {
		var p struct {
			Data []wireGroup `json:"data"`
			Meta struct {
				After *string `json:"after"`
			} `json:"list_metadata"`
		}
		q := url.Values{"directory": {directory}, "limit": {"100"}}
		if after != "" {
			q.Set("after", after)
		}
		if err := b.get(ctx, "/directory_groups", q, &p); err != nil {
			return nil, err
		}
		for _, g := range p.Data {
			l.Groups = append(l.Groups, Group{ID: g.ID, Name: g.Name})
		}
		if p.Meta.After == nil || *p.Meta.After == "" {
			break
		}
		after = *p.Meta.After
	}
	return l, nil
}
