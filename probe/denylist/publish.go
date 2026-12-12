package denylist

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/paymanprime/rating_pqc/probe/optout"
)

// Outcome records what happened to each intake request in one publishing run.
type Outcome struct {
	Applied  []string          `json:"applied"`            // references added to the list
	Already  []string          `json:"already,omitempty"`  // scope already on the list
	Held     map[string]string `json:"held,omitempty"`     // reference -> reason (too broad; waits for review)
	Rejected map[string]string `json:"rejected,omitempty"` // reference -> reason (invalid)
}

// Apply returns the next list: every valid request's scope added at once,
// unverified. Honouring a request that turns out to be unnecessary costs a few
// measurements; ignoring a real one costs trust. Scopes that are too broad are
// held for review, and invalid requests are rejected. The serial always
// increases and the issue time is now, so a run with no requests still renews
// the list's freshness.
func Apply(cur *List, reqs []optout.Request, now time.Time) (*List, Outcome) {
	next := &List{IssuedAt: now, Entries: []Entry{}}
	if cur != nil {
		next.Serial = cur.Serial
		next.Entries = slices.Clone(cur.Entries)
	}
	next.Serial++
	out := Outcome{Applied: []string{}, Held: map[string]string{}, Rejected: map[string]string{}}
	index := map[string]bool{}
	for _, e := range next.Entries {
		index[e.Type+"\x00"+e.Value] = true
	}
	for _, r := range reqs {
		err := r.Validate()
		switch {
		case errors.Is(err, optout.ErrTooBroad):
			out.Held[r.Ref] = err.Error()
			continue
		case err != nil:
			out.Rejected[r.Ref] = err.Error()
			continue
		}
		k := r.ScopeType + "\x00" + r.Scope
		if index[k] {
			out.Already = append(out.Already, r.Ref)
			continue
		}
		index[k] = true
		next.Entries = append(next.Entries, Entry{Type: r.ScopeType, Value: r.Scope, Added: now, Ref: r.Ref})
		out.Applied = append(out.Applied, r.Ref)
	}
	return next, out
}

// Removal is the record kept for every entry a person removes.
type Removal struct {
	Entry     Entry     `json:"entry"`
	Reason    string    `json:"reason"`
	By        string    `json:"by"`
	RemovedAt time.Time `json:"removed_at"`
	Serial    uint64    `json:"serial"` // serial of the list without the entry
}

// Remove drops one entry. Every removal needs a reason and a person.
func Remove(cur *List, typ, value, reason, by string, now time.Time) (*List, Removal, error) {
	if reason == "" || by == "" {
		return nil, Removal{}, errors.New("deny list: a removal needs a reason and the name of the person")
	}
	i := slices.IndexFunc(cur.Entries, func(e Entry) bool { return e.Type == typ && e.Value == value })
	if i < 0 {
		return nil, Removal{}, fmt.Errorf("deny list: no %s entry %q", typ, value)
	}
	next := &List{Serial: cur.Serial + 1, IssuedAt: now, Entries: slices.Delete(slices.Clone(cur.Entries), i, i+1)}
	return next, Removal{Entry: cur.Entries[i], Reason: reason, By: by, RemovedAt: now, Serial: next.Serial}, nil
}

// Add puts an entry on the list by hand, for example a held request a person
// approved, or a scope from a complaint received by email.
func Add(cur *List, typ, value, ref string, verified bool, now time.Time) (*List, error) {
	var v string
	var err error
	if typ == optout.Prefix {
		p, perr := optout.ParsePrefix(value)
		v, err = p.String(), perr
	} else if typ == optout.Host || typ == optout.Domain {
		v, err = optout.NormalizeName(value)
	} else {
		err = fmt.Errorf("deny list: unknown entry type %q", typ)
	}
	if err != nil {
		return nil, err
	}
	next, _ := Apply(cur, nil, now)
	for _, e := range next.Entries {
		if e.Type == typ && e.Value == v {
			return nil, fmt.Errorf("deny list: %s %s is already listed", typ, v)
		}
	}
	next.Entries = append(next.Entries, Entry{Type: typ, Value: v, Added: now, Ref: ref, Verified: verified})
	return next, nil
}
