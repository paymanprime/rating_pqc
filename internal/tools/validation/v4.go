package validation

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/ratings"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// V4 pass rules (Stage 3 plan, "V4: stability").
const (
	V4MinICC   = 0.95
	V4MaxSpan  = 2.0  // points
	V4MinShare = 0.95 // of suppliers whose scores span less than V4MaxSpan
	// V4Quiet: a supplier is chosen only if none of its endpoints has a
	// change pending or confirmed within this long ("none with a known
	// change"). An endpoint's first state is not a change: monitoring may have
	// started only the day before.
	V4Quiet = 7 * 24 * time.Hour
)

// V4Supplier is one supplier in the set, its evidence frozen at day 0.
type V4Supplier struct {
	ID       string           `json:"id"`
	Name     string           `json:"name"`
	Profile  string           `json:"profile"`
	Snapshot score.Snapshot   `json:"snapshot"`
	Targets  map[string]int64 `json:"targets"` // endpoint ID -> monitoring target
}

// V4Set is a V4 run: what was chosen and when it starts.
type V4Set struct {
	Run       string       `json:"run"`
	Tenant    string       `json:"tenant"`
	Start     time.Time    `json:"start"`
	Rounds    int          `json:"rounds"`
	Created   time.Time    `json:"created"`
	Jobs      int          `json:"jobs"`
	Endpoints int          `json:"endpoints"`
	Suppliers []V4Supplier `json:"suppliers"`
}

type v4Candidate struct {
	supplier string
	targets  map[string]int64
	quiet    bool
}

// SetupV4 chooses suppliers on the tenant's list with at least one monitored
// endpoint and no known change (V4Quiet), in an order hashed from the seed,
// until the set has at least want endpoints (or maxSuppliers suppliers). It
// freezes each one's evidence at start, and writes the rounds' jobs. The
// tenant's monitoring flag must be on, so its endpoints are targets. With
// dryRun it writes no jobs.
func SetupV4(ctx context.Context, db *sql.DB, bank *evidence.Bank, run, seed, tenant string, start time.Time, want, maxSuppliers int, dryRun bool, now time.Time) (*V4Set, error) {
	set := &V4Set{Run: run, Tenant: tenant, Start: start.UTC(), Rounds: monitor.V4Rounds, Created: now.UTC()}
	// Targets for a tenant whose monitoring was switched on since the planner's last run.
	if err := tenancy.Tx(ctx, db, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `SELECT pqr.monitor_sync()`)
		return err
	}); err != nil {
		return nil, err
	}
	err := tenancy.Tx(ctx, db, tenancy.ForTenant(tenant), func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT ts.supplier_id::text, e.host, e.port, e.protocol, t.id,
			NOT (os.pending IS NOT NULL OR (os.confirmed_at > $2 AND EXISTS (SELECT 1 FROM pqr.observation o
			  WHERE o.target_id = t.id AND o.class IS NOT NULL AND o.at < os.confirmed_at - interval '1 hour')))
			FROM pqr.tenant_supplier ts
			JOIN pqr.endpoint e ON e.supplier_id = ts.supplier_id AND e.removed_at IS NULL AND (e.tenant_id IS NULL OR e.tenant_id = ts.tenant_id)
			LEFT JOIN pqr.target t ON t.host = e.host AND t.port = e.port AND t.protocol = e.protocol
			LEFT JOIN pqr.observation_state os ON os.target_id = t.id
			WHERE ts.tenant_id = $1 AND NOT EXISTS (SELECT 1 FROM pqr.endpoint_exclusion x WHERE x.tenant_id = ts.tenant_id AND x.endpoint_id = e.id)`,
			tenant, now.Add(-V4Quiet))
		if err != nil {
			return err
		}
		cands := map[string]*v4Candidate{}
		for rs.Next() {
			var sup, host, proto string
			var port int
			var target sql.NullInt64
			var quiet sql.NullBool
			if err := rs.Scan(&sup, &host, &port, &proto, &target, &quiet); err != nil {
				rs.Close()
				return err
			}
			c := cands[sup]
			if c == nil {
				c = &v4Candidate{supplier: sup, targets: map[string]int64{}, quiet: true}
				cands[sup] = c
			}
			if !target.Valid {
				continue // not monitored: a protocol monitoring does not probe
			}
			if quiet.Valid && !quiet.Bool {
				c.quiet = false
				continue
			}
			c.targets[ratings.EndpointID(host, port, proto)] = target.Int64
		}
		rs.Close()
		if err := rs.Err(); err != nil {
			return err
		}
		var order []*v4Candidate
		for _, c := range cands {
			if c.quiet && len(c.targets) > 0 {
				order = append(order, c)
			}
		}
		sort.Slice(order, func(i, j int) bool { return rank(seed, order[i].supplier) < rank(seed, order[j].supplier) })
		for _, c := range order {
			if set.Endpoints >= want || len(set.Suppliers) >= maxSuppliers {
				break
			}
			in, err := ratings.Build(ctx, tx, bank, tenant, c.supplier, start)
			if err != nil {
				return err
			}
			set.Suppliers = append(set.Suppliers, V4Supplier{ID: c.supplier, Name: in.Name, Profile: in.Profile.Name, Snapshot: in.Snapshot, Targets: c.targets})
			set.Endpoints += len(c.targets)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(set.Suppliers) < 2 {
		return nil, fmt.Errorf("validation: only %d suppliers qualify; V4 needs monitored suppliers with no change in the last %v (is the tenant's monitoring flag on?)", len(set.Suppliers), V4Quiet)
	}
	if dryRun {
		return set, nil
	}
	var targets []int64
	seen := map[int64]bool{}
	for _, s := range set.Suppliers {
		for _, t := range s.Targets {
			if !seen[t] {
				seen[t] = true
				targets = append(targets, t)
			}
		}
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i] < targets[j] })
	err = tenancy.Tx(ctx, db, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		n, err := monitor.ScheduleV4(ctx, tx, targets, start, set.Rounds)
		set.Jobs = n
		return err
	})
	return set, err
}

// V4Row is one supplier's 21 scores.
type V4Row struct {
	Supplier, Name string
	Scores         []float64
	Span           float64
	Flips          []string // endpoints whose majority class changed between rounds
	Explained      string
}

// V4Report is the analysis.
type V4Report struct {
	ICC         float64
	Stable      int // suppliers spanning less than V4MaxSpan
	Rows        []V4Row
	Missing     int // target-rounds with no majority (carried forward)
	TargetRound int // target-rounds in all
	Unexplained []string
	Pass        bool
}

// AnalyseV4 scores each supplier once per round from that round's majority
// observations, with every other piece of evidence as frozen at day 0 and
// the snapshot dated day 0 (so freshness decay is not instability). A
// target with no majority in a round keeps its previous round's (day 0's
// for round 1) and is counted as missing. explained maps supplier IDs to
// the explanation of a span of V4MaxSpan or more.
func AnalyseV4(ctx context.Context, db *sql.DB, set *V4Set, m score.Method, explained map[string]string) (*V4Report, error) {
	type key struct {
		target int64
		round  int
	}
	obs := map[key]monitor.Obs{}
	have := map[key]bool{}
	err := tenancy.Tx(ctx, db, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		done := map[int64]bool{}
		for _, s := range set.Suppliers {
			for _, t := range s.Targets {
				if done[t] {
					continue
				}
				done[t] = true
				for r := 1; r <= set.Rounds; r++ {
					o, ok, err := monitor.RoundMajority(ctx, tx, t, r)
					if err != nil {
						return err
					}
					obs[key{t, r}], have[key{t, r}] = o, ok
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	rep := &V4Report{}
	var matrix [][]float64
	for _, s := range set.Suppliers {
		p, err := score.LookupProfile(s.Profile)
		if err != nil {
			return nil, err
		}
		row := V4Row{Supplier: s.ID, Name: s.Name}
		cur := map[string]*score.Endpoint{}
		for i := range s.Snapshot.Endpoints {
			e := s.Snapshot.Endpoints[i]
			cur[e.ID] = &e
		}
		classes := map[string]map[string]int{}
		for r := 1; r <= set.Rounds; r++ {
			snap := s.Snapshot
			snap.AsOf = set.Start
			snap.ID = fmt.Sprintf("%s/v4/%s/%d", set.Run, s.ID, r)
			snap.Endpoints = make([]score.Endpoint, len(s.Snapshot.Endpoints))
			for i, e := range s.Snapshot.Endpoints {
				if t, ok := s.Targets[e.ID]; ok {
					rep.TargetRound++
					k := key{t, r}
					if have[k] {
						o := obs[k]
						c := cur[e.ID]
						c.KEX, c.Chain, c.ObservedAt = nil, nil, time.Time{}
						if !monitor.Failed(o.Class) && o.KEX != nil {
							c.KEX, c.Chain, c.ObservedAt = o.KEX, o.Chain, set.Start
						}
						if classes[e.ID] == nil {
							classes[e.ID] = map[string]int{}
						}
						classes[e.ID][o.Class]++
					} else {
						rep.Missing++
					}
					e = *cur[e.ID]
				}
				if e.KEX != nil {
					e.ObservedAt = set.Start
				}
				snap.Endpoints[i] = e
			}
			res, err := score.Score(snap, p, m)
			if err != nil {
				return nil, fmt.Errorf("validation: %s round %d: %w", s.ID, r, err)
			}
			row.Scores = append(row.Scores, res.Score)
		}
		row.Span = Span(row.Scores)
		for id, cs := range classes {
			if len(cs) > 1 {
				var parts []string
				for c, n := range cs {
					parts = append(parts, fmt.Sprintf("%s ×%d", c, n))
				}
				sort.Strings(parts)
				row.Flips = append(row.Flips, id+": "+strings.Join(parts, ", "))
			}
		}
		sort.Strings(row.Flips)
		if row.Span < V4MaxSpan {
			rep.Stable++
		} else if x := strings.TrimSpace(explained[s.ID]); x != "" {
			row.Explained = x
		} else {
			rep.Unexplained = append(rep.Unexplained, s.ID)
		}
		rep.Rows = append(rep.Rows, row)
		matrix = append(matrix, row.Scores)
	}
	if len(matrix) < 2 {
		return nil, errors.New("validation: V4 needs at least two suppliers")
	}
	if rep.ICC, err = ICC(matrix); err != nil {
		return nil, err
	}
	sort.Slice(rep.Rows, func(i, j int) bool { return rep.Rows[i].Span > rep.Rows[j].Span })
	rep.Pass = rep.ICC >= V4MinICC && float64(rep.Stable) >= V4MinShare*float64(len(rep.Rows)) && len(rep.Unexplained) == 0
	return rep, nil
}

// Markdown renders the report.
func (r *V4Report) Markdown(set *V4Set) string {
	var b strings.Builder
	n := len(r.Rows)
	fmt.Fprintf(&b, "# V4 stability: %s\n\n%d suppliers, %d endpoints, %d rounds from %s. Evidence frozen at day 0.\n\n",
		set.Run, n, set.Endpoints, set.Rounds, set.Start.Format("2006-01-02 15:04 MST"))
	fmt.Fprintf(&b, "- Intraclass correlation ICC(1,1): **%.4f** (pass at %.2f or more)\n", r.ICC, V4MinICC)
	fmt.Fprintf(&b, "- Suppliers spanning less than %.0f points: **%d of %d** (%.1f%%; pass at %.0f%% or more)\n",
		V4MaxSpan, r.Stable, n, 100*float64(r.Stable)/float64(max(n, 1)), 100*V4MinShare)
	fmt.Fprintf(&b, "- Endpoint-rounds with no observation, carried forward: %d of %d\n\n", r.Missing, r.TargetRound)
	b.WriteString("| Supplier | Span | Min | Max | Endpoints that changed class | Explanation |\n|---|---|---|---|---|---|\n")
	for _, row := range r.Rows {
		lo, hi := row.Scores[0], row.Scores[0]
		for _, x := range row.Scores {
			lo, hi = min(lo, x), max(hi, x)
		}
		ex := row.Explained
		if row.Span >= V4MaxSpan && ex == "" {
			ex = "**needed**"
		}
		fmt.Fprintf(&b, "| %s | %.2f | %.1f | %.1f | %s | %s |\n", mdCell(row.Name), row.Span, lo, hi, mdCell(strings.Join(row.Flips, "; ")), mdCell(ex))
	}
	b.WriteString("\n## Verdict\n\n")
	switch {
	case r.Pass:
		b.WriteString("Pass.\n")
	case len(r.Unexplained) > 0 && r.ICC >= V4MinICC && float64(r.Stable) >= V4MinShare*float64(n):
		fmt.Fprintf(&b, "Not yet: %d suppliers spanning %.0f points or more need an explanation (`-explained`).\n", len(r.Unexplained), V4MaxSpan)
	default:
		b.WriteString("Fail.\n")
	}
	return b.String()
}

func mdCell(s string) string { return strings.NewReplacer("|", "\\|", "\n", " ").Replace(s) }
