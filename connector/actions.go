package connector

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// Item is something open for a supplier, from which an action is written:
// a finding of its latest rating, an evidence request not yet answered, or
// a signed-handshake challenge not yet answered (as in the regulator pack's
// open actions, without disputes, which are a process and not a fix).
type Item struct {
	Kind   string // finding, campaign, challenge
	Code   string // the finding's code; the campaign or challenge's own
	Ref    string // the endpoint or item
	Detail string
}

// ActionKey is an action's key in the platform: stable for the same item of
// the same supplier, and safe in an encoded query.
func ActionKey(supplier string, it Item) string {
	h := sha256.Sum256([]byte(supplier + "\x00" + it.Kind + "\x00" + it.Code + "\x00" + it.Ref))
	return "pqr-" + hex.EncodeToString(h[:12])
}

// Title is the issue's short description.
func (it Item) Title() string {
	var t string
	switch it.Kind {
	case "campaign":
		t = "PQC evidence request not yet answered"
	case "challenge":
		t = "PQC signed-handshake challenge not yet answered: " + it.Ref
	default:
		t = "PQC finding " + it.Code
		if it.Ref != "" {
			t += " on " + it.Ref
		}
		if it.Detail != "" {
			t += ": " + it.Detail
		}
	}
	return trim(strings.Join(strings.Fields(t), " "), 160)
}

// Actions are the actions to write for a supplier: one open per current item,
// and one closed for each key written open before whose item has gone.
// Their order is stable, so a pass writes them in the same order.
func Actions(supplier string, items []Item, previous []string) (actions []Action, open []string) {
	seen := map[string]bool{}
	for _, it := range items {
		k := ActionKey(supplier, it)
		if seen[k] {
			continue
		}
		seen[k] = true
		actions = append(actions, Action{Key: k, Title: it.Title(), Open: true})
		open = append(open, k)
	}
	gone := []string{}
	for _, k := range previous {
		if !seen[k] && keyRE.MatchString(k) {
			gone = append(gone, k)
		}
	}
	sort.Strings(gone)
	for _, k := range gone {
		actions = append(actions, Action{Key: k, Open: false}) // the title stays as written
	}
	sort.Strings(open)
	return actions, open
}

// SameKeys reports whether two sorted key lists are equal.
func SameKeys(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
