// Package profileadmin runs the two steps before a tenant's custom profile
// is switched on: validation (score.ValidateProfile and score.UpgradeCheck)
// and a back-test preview of the tenant's own portfolio under the default
// and the custom profile.
package profileadmin

import (
	"math"
	"sort"

	"github.com/paymanprime/rating_pqc/score"
)

// Mover is one supplier whose rating the custom profile changes.
type Mover struct {
	Supplier   string  `json:"supplier"`
	Name       string  `json:"name,omitempty"`
	Before     float64 `json:"before"`
	After      float64 `json:"after"`
	BandBefore string  `json:"band_before"`
	Now        string  `json:"band_after"`
}

// Preview is what the administrator sees before activating.
type Preview struct {
	Suppliers   int     `json:"suppliers"`
	Tau         float64 `json:"tau"` // Kendall's tau-b between the two orderings
	MeanDelta   float64 `json:"mean_delta"`
	BandChanges int     `json:"band_changes"`
	Movers      []Mover `json:"movers"` // largest absolute changes first, at most 20
	Method      string  `json:"method,omitempty"`
	Base        string  `json:"base,omitempty"`
	Seconds     float64 `json:"seconds,omitempty"`
}

// Run scores every snapshot under both profiles with the same method, so the
// bootstrap draws are shared and differences are the profile's alone.
func Run(snaps []score.Snapshot, base, custom *score.Profile, m score.Method) (*Preview, error) {
	p := &Preview{Suppliers: len(snaps), Method: m.Version, Base: base.Name + "@" + base.Version, Movers: []Mover{}}
	var a, b []float64
	for _, s := range snaps {
		x, err := score.Score(s, base, m)
		if err != nil {
			return nil, err
		}
		y, err := score.Score(s, custom, m)
		if err != nil {
			return nil, err
		}
		a, b = append(a, x.Score), append(b, y.Score)
		p.MeanDelta += y.Score - x.Score
		if x.Band != y.Band {
			p.BandChanges++
		}
		p.Movers = append(p.Movers, Mover{Supplier: s.ID, Before: x.Score, After: y.Score, BandBefore: x.Band, Now: y.Band})
	}
	if len(snaps) > 0 {
		p.MeanDelta /= float64(len(snaps))
	}
	p.Tau = tauB(a, b)
	sort.SliceStable(p.Movers, func(i, j int) bool {
		return math.Abs(p.Movers[i].After-p.Movers[i].Before) > math.Abs(p.Movers[j].After-p.Movers[j].Before)
	})
	if len(p.Movers) > 20 {
		p.Movers = p.Movers[:20]
	}
	return p, nil
}

func tauB(a, b []float64) float64 {
	var c, d, ta, tb float64
	for i := range a {
		for j := i + 1; j < len(a); j++ {
			x, y := a[i]-a[j], b[i]-b[j]
			switch {
			case x == 0 && y == 0:
			case x == 0:
				ta++
			case y == 0:
				tb++
			case x*y > 0:
				c++
			default:
				d++
			}
		}
	}
	if c+d+ta == 0 || c+d+tb == 0 {
		return 1
	}
	return (c - d) / math.Sqrt((c+d+ta)*(c+d+tb))
}

// Ready says whether a profile may be activated: no errors from either check.
func Ready(problems []score.Problem) bool {
	for _, p := range problems {
		if p.Error {
			return false
		}
	}
	return true
}
