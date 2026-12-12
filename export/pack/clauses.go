package pack

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
)

// Clause is a contract-clause template (Stage 4 plan, "Contract language").
// Counsel approves the text; the platform fills the variables from the
// supplier's findings. A template whose status does not begin "approved" is
// shown as a draft.
type Clause struct {
	ID        string   `json:"id"`
	Version   string   `json:"version"`
	Status    string   `json:"status"`
	Title     string   `json:"title"`
	Variables []string `json:"variables"`
	Text      string   `json:"text"`
}

var placeholder = regexp.MustCompile(`\{\{([a-z_]+)\}\}`)

// Approved reports whether counsel has approved the template.
func (c Clause) Approved() bool { return strings.HasPrefix(c.Status, "approved") }

// LoadClauses reads the clause templates shipped with this build. A
// template must use exactly the variables it declares.
func LoadClauses() ([]Clause, error) {
	ents, err := fs.Glob(files, "clauses/*.json")
	if err != nil {
		return nil, err
	}
	sort.Strings(ents)
	var out []Clause
	for _, e := range ents {
		b, err := files.ReadFile(e)
		if err != nil {
			return nil, err
		}
		var c Clause
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(&c); err != nil {
			return nil, fmt.Errorf("%s: %w", e, err)
		}
		used := map[string]bool{}
		for _, m := range placeholder.FindAllStringSubmatch(c.Text, -1) {
			used[m[1]] = true
		}
		for _, v := range c.Variables {
			if !used[v] {
				return nil, fmt.Errorf("%s: declares %s but does not use it", e, v)
			}
			delete(used, v)
		}
		for v := range used {
			return nil, fmt.Errorf("%s: uses %s without declaring it", e, v)
		}
		if strings.Contains(placeholder.ReplaceAllString(c.Text, ""), "{{") {
			return nil, fmt.Errorf("%s: a malformed placeholder", e)
		}
		out = append(out, c)
	}
	return out, nil
}

// Fill puts the values into the template. Every declared variable must have
// a non-empty value; values are inserted as text, never re-expanded.
func (c Clause) Fill(vals map[string]string) (string, error) {
	for _, v := range c.Variables {
		if strings.TrimSpace(vals[v]) == "" {
			return "", fmt.Errorf("clause %s: no value for %s", c.ID, v)
		}
	}
	return placeholder.ReplaceAllStringFunc(c.Text, func(m string) string {
		return strings.TrimSpace(vals[m[2:len(m)-2]])
	}), nil
}
