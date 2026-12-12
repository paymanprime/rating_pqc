package score

import (
	"embed"
	"fmt"
	"sort"
	"strings"
)

// The profiles that ship (5 December plan, "Policy profiles"): CNSA-aligned,
// the default; Web PKI 2027, which applies only the browser rule; and NIST
// IR 8547 (Stage 5), which follows NIST's final transition schedule and
// supersedes the provisional NIST transition profile. A profile change is a
// new file under a new version, with its own back-test.
//
//go:embed profiles/*.json
var profileFiles embed.FS

// DefaultProfile is the profile a tenant gets unless it chooses another.
const DefaultProfile = "cnsa-aligned"

// Profiles returns every shipped profile by name.
func Profiles() (map[string]*Profile, error) {
	ents, err := profileFiles.ReadDir("profiles")
	if err != nil {
		return nil, err
	}
	out := map[string]*Profile{}
	for _, e := range ents {
		b, err := profileFiles.ReadFile("profiles/" + e.Name())
		if err != nil {
			return nil, err
		}
		p, err := LoadProfile(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if p.Name+".json" != e.Name() {
			return nil, fmt.Errorf("%s names profile %q", e.Name(), p.Name)
		}
		out[p.Name] = p
	}
	return out, nil
}

// Superseded names the profiles kept only so that ratings made with them
// still recompute: a buyer may keep one but not choose it anew. The file is
// unchanged, so its hash is too.
var Superseded = map[string]string{
	"nist-transition": "nist-ir8547", // provisional until NIST IR 8547 was final (Stage 5)
}

// ProfileNames lists the profiles a buyer may choose, in order.
func ProfileNames() []string {
	ps, _ := Profiles()
	var ns []string
	for n := range ps {
		if Superseded[n] == "" {
			ns = append(ns, n)
		}
	}
	sort.Strings(ns)
	return ns
}

// LookupProfile returns a shipped profile by name, or by name@version.
func LookupProfile(name string) (*Profile, error) {
	ps, err := Profiles()
	if err != nil {
		return nil, err
	}
	n, v, _ := strings.Cut(name, "@")
	p, ok := ps[n]
	if !ok || (v != "" && v != p.Version) {
		return nil, fmt.Errorf("score: no profile %q", name)
	}
	return p, nil
}
