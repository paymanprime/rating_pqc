package score

import (
	"sort"
	"time"
)

// Flow is a buyer data flow to one supplier endpoint.
type Flow struct {
	Endpoint string  `json:"endpoint"`
	X        float64 `json:"x"` // years the data must stay confidential
}

// Service is what the buyer knows about one supplier service.
type Service struct {
	Supplier     string     `json:"supplier"`
	Tier         int        `json:"tier"` // 1 (critical) to 4
	Flows        []Flow     `json:"flows"`
	RoadmapDate  *time.Time `json:"roadmap_date,omitempty"` // dated roadmap for post-quantum key establishment
	RoadmapGrade Grade      `json:"roadmap_grade,omitempty"`
	RequiredBy   *time.Time `json:"required_by,omitempty"` // the buyer's own required date
}

// Buyer settings: the planning horizon z (years) for the algorithm family in use.
type Buyer struct {
	Z float64
}

// Criticality weights c for tiers 1 to 4.
var Criticality = [5]float64{0, 1.0, 0.6, 0.3, 0.1}

const defaultY = 4.0 // years to post-quantum key establishment without a graded roadmap

// Placement is one supplier's triage result.
type Placement struct {
	Supplier string
	Class    string // T0..T4
	Reason   string
	Priority float64 // c * (1 - R_lo/100); larger first within a class
}

// Triage applies the fixed rules; the first class that applies wins.
func Triage(sv Service, s Snapshot, r Rating, p *Profile, b Buyer) (Placement, error) {
	pl := Placement{Supplier: sv.Supplier, Priority: Criticality[sv.Tier] * (1 - r.Lo/100)}
	byID := map[string]*Endpoint{}
	for i := range s.Endpoints {
		byID[s.Endpoints[i].ID] = &s.Endpoints[i]
	}
	relevant := func(e *Endpoint) bool { return e.Declared || e.Omega >= 0.3 }

	// T0: a buyer-relevant endpoint violates a dated rule effective within 120 days.
	horizon := s.AsOf.Add(120 * 24 * time.Hour)
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		e := byID[id]
		if !relevant(e) || e.KEX == nil {
			continue
		}
		_, fs, err := p.Alpha(e, s.AsOf)
		if err != nil {
			return pl, err
		}
		for _, f := range fs {
			if f.Code == "DATED" && !f.Date.After(horizon) {
				pl.Class, pl.Reason = "T0", e.ID+": "+f.Detail
				return pl, nil
			}
		}
	}

	// T1: a confirmed data-flow endpoint with kappa <= 0.25 and margin z-(x+y) < 0.
	y := defaultY
	if sv.RoadmapDate != nil && sv.RoadmapGrade >= E2 {
		y = days(s.AsOf, *sv.RoadmapDate) / 365.25
		if y < 0 {
			y = 0
		}
	}
	for _, fl := range sv.Flows {
		e := byID[fl.Endpoint]
		if e == nil || e.KEX == nil {
			continue
		}
		k, _, err := p.Kappa(e.KEX)
		if err != nil {
			return pl, err
		}
		if k <= 0.25 && b.Z-(fl.X+y) < 0 {
			pl.Class, pl.Reason = "T1", e.ID
			return pl, nil
		}
	}

	// T2: tier 1 with coverage below 0.30.
	if sv.Tier == 1 && r.Coverage < 0.30 {
		pl.Class = "T2"
		return pl, nil
	}
	// T3: no dated roadmap at E2 or better, or later than the buyer requires.
	if sv.RoadmapDate == nil || sv.RoadmapGrade < E2 || (sv.RequiredBy != nil && sv.RoadmapDate.After(*sv.RequiredBy)) {
		pl.Class = "T3"
		return pl, nil
	}
	pl.Class = "T4"
	return pl, nil
}

// Order sorts placements by class, then by priority, then by supplier for ties.
func Order(ps []Placement) {
	sort.SliceStable(ps, func(i, j int) bool {
		if ps[i].Class != ps[j].Class {
			return ps[i].Class < ps[j].Class
		}
		if ps[i].Priority != ps[j].Priority {
			return ps[i].Priority > ps[j].Priority
		}
		return ps[i].Supplier < ps[j].Supplier
	})
}
