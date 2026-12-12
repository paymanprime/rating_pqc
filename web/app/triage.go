package app

import (
	"database/sql"
	"encoding/json"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/score"
)

// The triage list (Stage 3 plan, "Triage and the triage list"): per
// supplier the class and reason, band with score and interval, coverage, the
// latest confirmed observation and the first action; sortable and
// filterable; the four portfolio figures above it.
func (s *Server) triageRoutes() []Route {
	return []Route{
		{"GET", "/app/triage", BuyerRead, "ratings", s.triage},
	}
}

// FirstAction is the 5 December plan's first action for each class.
var FirstAction = map[string]string{
	"T0": "Obtain a written reissue or change date",
	"T1": "Ask for hybrid key exchange on that endpoint; consider an interim control",
	"T2": "Send a tier-1 evidence request with a deadline",
	"T3": "Write the date into the next renewal",
	"T4": "Review at the normal cycle",
}

// ClassName names the classes.
var ClassName = map[string]string{"T0": "Dated break", "T1": "Harvest exposure", "T2": "Unverified critical", "T3": "Roadmap gap", "T4": "Monitor"}

type triageRow struct {
	ID, Name, Class, Reason, Band, Action, ClassName string
	Tier                                             int
	Score, Lo, Hi, Coverage, Priority                float64
	Observed                                         sql.NullTime
	Rated                                            time.Time
}

type triagePage struct {
	Rows       []triageRow
	Counts     map[string]int
	Classes    []string
	Coverage   float64
	Mean       float64
	Weakest    float64
	HasWeakest bool
	Sort, Dir  string
	Filter     map[string]string
}

func (s *Server) triage(c *Call) error {
	q := c.R.URL.Query()
	p := triagePage{Counts: map[string]int{}, Classes: []string{"T0", "T1", "T2", "T3", "T4"}, Sort: q.Get("sort"), Dir: q.Get("dir"),
		Filter: map[string]string{"class": q.Get("class"), "band": q.Get("band"), "tier": q.Get("tier")}}
	var covered, applicable int
	err := c.Tx(func(tx *sql.Tx) error {
		rs, err := tx.Query(`SELECT s.id::text, coalesce(NULLIF(ts.label, ''), s.name), ts.tier, r.triage_class, r.triage_reason, r.band,
			r.score::float8, r.lo::float8, r.hi::float8, r.coverage::float8, r.covered, r.applicable, r.priority::float8, r.computed_at,
			(SELECT max(st.observed_at) FROM pqr.endpoint e JOIN pqr.target t ON t.host = e.host AND t.port = e.port AND t.protocol = e.protocol
			   JOIN pqr.observation_state st ON st.target_id = t.id WHERE e.supplier_id = s.id AND e.removed_at IS NULL)
			FROM pqr.tenant_supplier ts JOIN pqr.supplier s ON s.id = ts.supplier_id
			JOIN LATERAL (SELECT * FROM pqr.rating r WHERE r.tenant_id = ts.tenant_id AND r.supplier_id = s.id ORDER BY computed_at DESC LIMIT 1) r ON true
			WHERE ts.tenant_id = $1`, c.P.Tenant)
		if err != nil {
			return err
		}
		defer rs.Close()
		var cw, cwr float64
		for rs.Next() {
			var r triageRow
			var cov, app int
			if err := rs.Scan(&r.ID, &r.Name, &r.Tier, &r.Class, &r.Reason, &r.Band, &r.Score, &r.Lo, &r.Hi, &r.Coverage, &cov, &app, &r.Priority, &r.Rated, &r.Observed); err != nil {
				return err
			}
			r.Action, r.ClassName = FirstAction[r.Class], ClassName[r.Class]
			p.Counts[r.Class]++
			covered, applicable = covered+cov, applicable+app
			w := score.Criticality[r.Tier]
			cw, cwr = cw+w, cwr+w*r.Score
			if r.Tier == 1 && (!p.HasWeakest || r.Lo < p.Weakest) {
				p.Weakest, p.HasWeakest = r.Lo, true
			}
			if (p.Filter["class"] == "" || p.Filter["class"] == r.Class) && (p.Filter["band"] == "" || p.Filter["band"] == r.Band) &&
				(p.Filter["tier"] == "" || p.Filter["tier"] == string(rune('0'+r.Tier))) {
				p.Rows = append(p.Rows, r)
			}
		}
		if cw > 0 {
			p.Mean = cwr / cw
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	if applicable > 0 {
		p.Coverage = float64(covered) / float64(applicable)
	}
	SortTriage(p.Rows, p.Sort, p.Dir == "desc")
	return c.render("triage", "Triage", p)
}

// SortTriage orders the list. The default is the plan's: by class, then by
// criticality times (1 - R_lo/100), then by name, so ties never reorder
// between page loads. Any column can be chosen; name breaks every tie.
func SortTriage(rows []triageRow, by string, desc bool) {
	key := func(r triageRow) (string, float64) {
		switch by {
		case "name":
			return strings.ToLower(r.Name), 0
		case "band":
			return r.Band, 0
		case "score":
			return "", r.Score
		case "lo":
			return "", r.Lo
		case "coverage":
			return "", r.Coverage
		case "tier":
			return "", float64(r.Tier)
		case "observed":
			if !r.Observed.Valid {
				return "", math.Inf(-1)
			}
			return "", float64(r.Observed.Time.Unix())
		}
		return r.Class, -r.Priority
	}
	sort.SliceStable(rows, func(i, j int) bool {
		si, fi := key(rows[i])
		sj, fj := key(rows[j])
		less, eq := false, false
		if si != sj {
			less = si < sj
		} else if fi != fj {
			less = fi < fj
		} else {
			eq = true
		}
		if eq {
			return strings.ToLower(rows[i].Name) < strings.ToLower(rows[j].Name)
		}
		if desc {
			return !less
		}
		return less
	})
}

func decodeFindings(b []byte) []score.Finding {
	var fs []score.Finding
	_ = json.Unmarshal(b, &fs)
	return fs
}
