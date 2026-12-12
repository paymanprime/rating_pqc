// Package evidence is Stage 3's evidence side: the question bank, tiers and
// pre-fill, supplier import, campaigns and their mail, and conversion
// results (Stage 3 plan, "Suppliers, questions, campaigns and the portal").
package evidence

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
)

// The bank is structured text M maintains (Stage 3 plan, "The question bank
// and tiers"). The application and the engine render it, so wording changes
// need no code.
//
//go:embed bank.json
var bankJSON []byte

// Rubric is the grading guidance for one item.
type Rubric struct {
	Meets   string `json:"meets"`
	Partly  string `json:"partly"`
	DoesNot string `json:"does_not"`
}

// Question is one item in dimensions 3 to 6.
type Question struct {
	ID         string   `json:"id"`
	Dim        int      `json:"dim"`
	Importance float64  `json:"importance"`
	Set        string   `json:"set"` // core5, core12 or full: which tiers are asked it
	Topic      string   `json:"topic"`
	Question   string   `json:"question"`
	Rubric     Rubric   `json:"rubric"`
	Evidence   string   `json:"evidence"`
	Prefill    string   `json:"prefill,omitempty"` // kex or chain: what monitoring has seen, shown to confirm or correct
	NotFor     []string `json:"not_for,omitempty"` // service kinds it does not apply to
	Roadmap    bool     `json:"roadmap,omitempty"` // the answer also gives the planned date for post-quantum key establishment (triage)
}

// Observed is an item computed from scans, never asked.
type Observed struct {
	ID         string  `json:"id"`
	Dim        int     `json:"dim"`
	Importance float64 `json:"importance"`
	Topic      string  `json:"topic"`
}

// Bank is the whole question bank.
type Bank struct {
	Version  string            `json:"version"`
	Note     string            `json:"note"`
	Tiers    map[string]string `json:"tiers"` // tier -> the largest set it is asked
	Items    []Question        `json:"items"`
	Observed []Observed        `json:"observed"`

	byID map[string]*Question
}

// Service kinds a supplier's service can have, for applicability.
var ServiceKinds = []string{"software", "hardware", "mixed"}

var setRank = map[string]int{"core5": 1, "core12": 2, "full": 3}

// LoadBank parses a bank and checks it.
func LoadBank(b []byte) (*Bank, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var bk Bank
	if err := d.Decode(&bk); err != nil {
		return nil, fmt.Errorf("bank: %w", err)
	}
	bk.byID = map[string]*Question{}
	for i := range bk.Items {
		q := &bk.Items[i]
		if q.Dim < 3 || q.Dim > 6 || q.Importance <= 0 || setRank[q.Set] == 0 || q.Question == "" {
			return nil, fmt.Errorf("bank: item %q is malformed", q.ID)
		}
		if bk.byID[q.ID] != nil {
			return nil, fmt.Errorf("bank: item %q twice", q.ID)
		}
		bk.byID[q.ID] = q
	}
	for t := 1; t <= 4; t++ {
		if setRank[bk.Tiers[fmt.Sprint(t)]] == 0 {
			return nil, fmt.Errorf("bank: tier %d asks no set", t)
		}
	}
	return &bk, nil
}

var defaultBank *Bank

func init() {
	b, err := LoadBank(bankJSON)
	if err != nil {
		panic(err)
	}
	defaultBank = b
}

// Default is the embedded bank.
func Default() *Bank { return defaultBank }

// Get returns an item by id.
func (b *Bank) Get(id string) (*Question, bool) {
	q, ok := b.byID[id]
	return q, ok
}

// Applies reports whether an item applies to a service kind, and why not.
func (q *Question) Applies(kind string) (bool, string) {
	for _, k := range q.NotFor {
		if k == kind {
			return false, "does not apply to a " + kind + " service"
		}
	}
	return true, ""
}

// Asked returns the items a supplier of this tier and service kind is asked,
// in bank order. Items not asked are not applicable by tier: they leave the
// denominator, and coverage says so.
func (b *Bank) Asked(tier int, kind string) []Question {
	max := setRank[b.Tiers[fmt.Sprint(tier)]]
	var out []Question
	for _, q := range b.Items {
		if setRank[q.Set] > max {
			continue
		}
		if ok, _ := q.Applies(kind); !ok {
			continue
		}
		out = append(out, q)
	}
	return out
}

// AskedFor reports whether one item is asked of a tier and kind, with the
// reason if not.
func (b *Bank) AskedFor(id string, tier int, kind string) (bool, string) {
	q, ok := b.byID[id]
	if !ok {
		return false, "not in the bank"
	}
	if ok, why := q.Applies(kind); !ok {
		return false, why
	}
	if setRank[q.Set] > setRank[b.Tiers[fmt.Sprint(tier)]] {
		return false, fmt.Sprintf("not asked of tier %d", tier)
	}
	return true, ""
}

// IDs lists every item id, sorted.
func (b *Bank) IDs() []string {
	var ids []string
	for _, q := range b.Items {
		ids = append(ids, q.ID)
	}
	sort.Strings(ids)
	return ids
}
