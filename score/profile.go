package score

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// SigRule maps a key to a level. The first matching rule wins.
type SigRule struct {
	Alg     string  `json:"alg"`
	Param   string  `json:"param,omitempty"`    // empty matches any
	MinBits int     `json:"min_bits,omitempty"` // RSA: inclusive lower bound
	MaxBits int     `json:"max_bits,omitempty"` // RSA: inclusive upper bound; 0 means none
	Level   float64 `json:"level"`
}

// DatedRule changes a level from a date, and is flagged before it.
type DatedRule struct {
	ID         string    `json:"id"`
	AppliesTo  string    `json:"applies_to"` // browser_facing
	CAAlg      string    `json:"ca_alg"`     // condition: any CA key with this alg and param
	CAParam    string    `json:"ca_param"`
	FlagFrom   time.Time `json:"flag_from"`
	Effective  time.Time `json:"effective"`
	AlphaAfter float64   `json:"alpha_after"`
}

// Profile is a named, versioned policy: what each observation is worth.
type Profile struct {
	Name     string             `json:"profile"`
	Version  string             `json:"version"`
	TLS      map[string]float64 `json:"tls"`
	SSH      map[string]float64 `json:"ssh"`
	PQFloor  float64            `json:"pq_supported_floor"` // a hybrid is supported but a browser-like client gets classical
	SSHOrder []string           `json:"ssh_mainstream_client"`
	Sig      []SigRule          `json:"signature"`
	Dated    []DatedRule        `json:"dated_rules"`
}

// LoadProfile parses a profile and rejects unknown fields.
func LoadProfile(b []byte) (*Profile, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var p Profile
	if err := d.Decode(&p); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	if p.Name == "" || p.Version == "" {
		return nil, fmt.Errorf("profile: name and version are required")
	}
	return &p, nil
}

// Hash is SHA-256 over the canonical re-encoding (fixed field order, sorted
// map keys), so whitespace and key order in the file do not change it.
func (p *Profile) Hash() string {
	b, _ := json.Marshal(p)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Kappa is the key-establishment level of one observation.
func (p *Profile) Kappa(k *KEX) (float64, []Finding, error) {
	switch k.Protocol {
	case "tls":
		l, ok := p.TLS[k.Group]
		if !ok {
			return 0, nil, fmt.Errorf("profile %s: TLS group %q has no level", p.Name, k.Group)
		}
		if k.PQSupported && l < p.PQFloor {
			return p.PQFloor, nil, nil
		}
		return l, nil, nil
	case "ssh":
		offered := map[string]bool{}
		for _, a := range k.Offered {
			offered[a] = true
		}
		// The client chooses in SSH: the first algorithm in its own list that the
		// server also offers (RFC 4253, Section 7.1).
		for _, a := range p.SSHOrder {
			if offered[a] {
				l, ok := p.SSH[a]
				if !ok {
					return 0, nil, fmt.Errorf("profile %s: SSH method %q has no level", p.Name, a)
				}
				return l, nil, nil
			}
		}
		best := -1.0
		for _, a := range k.Offered {
			if l, ok := p.SSH[a]; ok && l > best {
				best = l
			}
		}
		f := []Finding{{Code: "SSHNOCOMMON", Detail: "no key exchange in common with the mainstream client"}}
		if best < 0 {
			return 0, f, nil
		}
		return best, f, nil
	}
	return 0, nil, fmt.Errorf("profile: unknown protocol %q", k.Protocol)
}

// KeyLevel is a key's level in the profile (the back-test's zone check).
func (p *Profile) KeyLevel(k Key) (float64, error) { return p.keyLevel(k) }

func (p *Profile) keyLevel(k Key) (float64, error) {
	if k.SHA1 {
		return 0, nil
	}
	for _, r := range p.Sig {
		if r.Alg != k.Alg || (r.Param != "" && r.Param != k.Param) {
			continue
		}
		if r.MinBits > 0 && k.Bits < r.MinBits {
			continue
		}
		if r.MaxBits > 0 && k.Bits > r.MaxBits {
			continue
		}
		return r.Level, nil
	}
	return 0, fmt.Errorf("profile %s: key %s %s %d has no level", p.Name, k.Alg, k.Param, k.Bits)
}

// Alpha is the minimum level over the leaf and every CA key in the path,
// after dated rules for the as-of time.
func (p *Profile) Alpha(e *Endpoint, asOf time.Time) (float64, []Finding, error) {
	if len(e.Chain) == 0 {
		return 0, nil, fmt.Errorf("endpoint %s: no authentication keys", e.ID)
	}
	a := 1.0
	for _, k := range e.Chain {
		l, err := p.keyLevel(k)
		if err != nil {
			return 0, nil, err
		}
		if l < a {
			a = l
		}
	}
	var fs []Finding
	for _, r := range p.Dated {
		if r.AppliesTo == "browser_facing" && !e.BrowserFacing {
			continue
		}
		hit := false
		for _, k := range e.Chain {
			if k.CA && k.Alg == r.CAAlg && k.Param == r.CAParam {
				hit = true
			}
		}
		if !hit || asOf.Before(r.FlagFrom) {
			continue
		}
		fs = append(fs, Finding{Code: "DATED", Ref: e.ID, Detail: r.ID, Date: r.Effective})
		if !asOf.Before(r.Effective) && r.AlphaAfter < a {
			a = r.AlphaAfter
		}
	}
	return a, fs, nil
}
