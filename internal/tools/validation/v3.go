package validation

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/grading"
	"github.com/paymanprime/rating_pqc/internal/stats"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// V3 (Stage 4 plan, "V3: grading reliability"): 200 claim-and-evidence
// pairs drawn from the grading queue, stratified by question tier and
// evidence type, each graded twice, blind; and sigma_r = sd(r1 - r2) /
// sqrt 2, which replaces the method's placeholder.
//
// Restated in Stage 5 (plan, "Correction to V3"): on the joint scale of
// rubric level and grade, near misses cost almost nothing and a lax grader
// passes; V3 now requires linear-weighted kappa of at least 0.80 on the
// three rubric levels and on the five grades, each with its bootstrap
// interval. The joint scale is still reported, for continuity.

// V3Target is the kappa the plan requires on each scale, as a point estimate.
const V3Target = grading.Target

// QueueGrader names the item's original grade, copied in by the draw.
const QueueGrader = "queue"

// stratum is a queue item's question tier and evidence type.
func stratum(bank *evidence.Bank, question string, artefact bool) string {
	tier := "full"
	if q, ok := bank.Get(question); ok && q.Set != "" {
		tier = q.Set
	}
	kind := "statement"
	if artefact {
		kind = "document"
	}
	return tier + "/" + kind
}

func seeded(seed, id string) uint64 {
	h := sha256.Sum256([]byte(seed + ":" + id))
	return binary.BigEndian.Uint64(h[:8])
}

// DrawV3 draws n signer-graded items, allocated to strata in proportion
// (largest remainder), each stratum's items chosen by a seeded hash, and
// positions shuffled. Each item's original grade is copied in as the
// "queue" grader's. It runs as the service.
func DrawV3(ctx context.Context, db *sql.DB, bank *evidence.Bank, run, seed string, n int) (map[string]int, error) {
	if run == "" || seed == "" || n < 1 {
		return nil, fmt.Errorf("v3: a run name, a seed and a sample size are needed")
	}
	type item struct {
		id, stratum   string
		rubric, grade float64
	}
	var items []item
	err := tenancy.Tx(ctx, db, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pqr.v3_pair WHERE run = $1)`, run).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return fmt.Errorf("v3: run %s is already drawn", run)
		}
		rs, err := tx.QueryContext(ctx, `SELECT id::text, question_id, has_artefact, rubric::float8, grade FROM pqr.v3_candidates()`)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var it item
			var q string
			var art bool
			var grade int
			if err := rs.Scan(&it.id, &q, &art, &it.rubric, &grade); err != nil {
				return err
			}
			it.stratum, it.grade = stratum(bank, q, art), float64(grade)
			items = append(items, it)
		}
		return rs.Err()
	})
	if err != nil {
		return nil, err
	}
	if len(items) < n {
		return nil, fmt.Errorf("v3: %d graded items, fewer than the %d asked for", len(items), n)
	}
	by := map[string][]item{}
	for _, it := range items {
		by[it.stratum] = append(by[it.stratum], it)
	}
	names := make([]string, 0, len(by))
	for k := range by {
		names = append(names, k)
	}
	sort.Strings(names)
	alloc := map[string]int{}
	type rem struct {
		name string
		frac float64
	}
	var rems []rem
	given := 0
	for _, k := range names {
		exact := float64(n) * float64(len(by[k])) / float64(len(items))
		alloc[k] = int(math.Floor(exact))
		given += alloc[k]
		rems = append(rems, rem{k, exact - math.Floor(exact)})
	}
	sort.SliceStable(rems, func(i, j int) bool { return rems[i].frac > rems[j].frac })
	for i := 0; given < n; i++ {
		alloc[rems[i%len(rems)].name]++
		given++
	}
	var chosen []item
	for _, k := range names {
		xs := by[k]
		sort.Slice(xs, func(i, j int) bool { return seeded(seed, xs[i].id) < seeded(seed, xs[j].id) })
		chosen = append(chosen, xs[:alloc[k]]...)
	}
	sort.Slice(chosen, func(i, j int) bool {
		return seeded(seed+":position", chosen[i].id) < seeded(seed+":position", chosen[j].id)
	})
	err = tenancy.Tx(ctx, db, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		for i, it := range chosen {
			var pair string
			if err := tx.QueryRowContext(ctx, `INSERT INTO pqr.v3_pair (run, queue_id, stratum, position) VALUES ($1, $2, $3, $4) RETURNING id::text`,
				run, it.id, it.stratum, i+1).Scan(&pair); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.v3_grade (pair_id, grader, rubric, grade, note) VALUES ($1, $2, $3, $4, 'the original grade')`,
				pair, QueueGrader, it.rubric, int(it.grade)); err != nil {
				return err
			}
		}
		return nil
	})
	return alloc, err
}

// V3Pair is one pair's two grades.
type V3Pair struct {
	ID, Stratum     string
	Position        int
	RubricA, GradeA float64
	RubricB, GradeB float64
	NoteA, NoteB    string
}

// V3Report is the analysis.
type V3Report struct {
	Run, A, B string
	Pairs     int
	Missing   int     // pairs one grader has not graded
	Kappa     float64 // the joint scale (Stage 4's measure), for continuity
	Lo, Hi    float64
	// Stage 5: the measures V3 is judged on.
	Rubric, RubricLo, RubricHi float64
	Grade, GradeLo, GradeHi    float64
	SigmaR                     float64
	Exact                      int // pairs graded identically
	FullLevel                  []V3Pair
	ByStratum                  map[string]int
	Pass                       bool
	Small                      bool // fewer than 200 pairs
}

// joint places a grade on the joint ordinal scale: grade first, then rubric.
func joint(grade, rubric float64) int { return int(grade)*3 + int(math.Round(rubric*2)) }

// ReportV3 compares two graders' grades over a run.
func ReportV3(ctx context.Context, db *sql.DB, run, a, b string, seed uint64) (*V3Report, error) {
	var pairs []V3Pair
	r := &V3Report{Run: run, A: a, B: b, ByStratum: map[string]int{}}
	err := tenancy.Tx(ctx, db, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT p.id::text, p.stratum, p.position, ga.rubric::float8, ga.grade, gb.rubric::float8, gb.grade,
			coalesce(ga.note, ''), coalesce(gb.note, '')
			FROM pqr.v3_pair p LEFT JOIN pqr.v3_grade ga ON ga.pair_id = p.id AND ga.grader = $2
			LEFT JOIN pqr.v3_grade gb ON gb.pair_id = p.id AND gb.grader = $3
			WHERE p.run = $1 ORDER BY p.position`, run, a, b)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var p V3Pair
			var ra, ga, rb, gb sql.NullFloat64
			if err := rs.Scan(&p.ID, &p.Stratum, &p.Position, &ra, &ga, &rb, &gb, &p.NoteA, &p.NoteB); err != nil {
				return err
			}
			if !ra.Valid || !rb.Valid {
				r.Missing++
				continue
			}
			p.RubricA, p.GradeA, p.RubricB, p.GradeB = ra.Float64, ga.Float64, rb.Float64, gb.Float64
			pairs = append(pairs, p)
		}
		return rs.Err()
	})
	if err != nil {
		return nil, err
	}
	if len(pairs) < 2 {
		return nil, fmt.Errorf("v3: run %s has %d pairs graded by both %s and %s", run, len(pairs), a, b)
	}
	r.Pairs, r.Small = len(pairs), len(pairs) < 200
	ja, jb := make([]int, len(pairs)), make([]int, len(pairs))
	var d []float64
	for i, p := range pairs {
		ja[i], jb[i] = joint(p.GradeA, p.RubricA), joint(p.GradeB, p.RubricB)
		d = append(d, p.RubricA-p.RubricB)
		r.ByStratum[p.Stratum]++
		if ja[i] == jb[i] {
			r.Exact++
		}
		if math.Abs(p.RubricA-p.RubricB) >= 1 {
			r.FullLevel = append(r.FullLevel, p)
		}
	}
	const k = 15 // grades E0 to E4 by three rubric levels
	if r.Kappa, err = stats.WeightedKappa(ja, jb, k, true); err != nil {
		return nil, err
	}
	r.Lo, r.Hi, err = stats.Bootstrap(len(pairs), 2000, seed, func(idx []int) (float64, error) {
		xa, xb := make([]int, len(idx)), make([]int, len(idx))
		for i, j := range idx {
			xa[i], xb[i] = ja[j], jb[j]
		}
		return stats.WeightedKappa(xa, xb, k, true)
	})
	if err != nil {
		return nil, err
	}
	var mean float64
	for _, x := range d {
		mean += x
	}
	mean /= float64(len(d))
	var ss float64
	for _, x := range d {
		ss += (x - mean) * (x - mean)
	}
	r.SigmaR = math.Sqrt(ss/float64(len(d)-1)) / math.Sqrt2
	gp := make([]grading.Pair, len(pairs))
	for i, p := range pairs {
		gp[i] = grading.Pair{ID: p.ID, Rubric1: p.RubricA, Rubric2: p.RubricB, Grade1: int(p.GradeA), Grade2: int(p.GradeB)}
	}
	m, err := grading.Measure(gp, seed)
	if err != nil {
		return nil, err
	}
	r.Rubric, r.RubricLo, r.RubricHi, r.Grade, r.GradeLo, r.GradeHi = m.Rubric, m.RubricLo, m.RubricHi, m.Grade, m.GradeLo, m.GradeHi
	r.Pass = r.Rubric >= V3Target && r.Grade >= V3Target
	return r, nil
}

// Markdown is the report for the method paper.
func (r *V3Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# V3: grading reliability, run %s\n\nGraders %s and %s, blind to each other; %d pairs graded by both", r.Run, r.A, r.B, r.Pairs)
	if r.Missing > 0 {
		fmt.Fprintf(&b, " (%d not yet graded by both)", r.Missing)
	}
	fmt.Fprintf(&b, ".\n\n| Measure | Linear-weighted kappa | 95%% bootstrap interval |\n|---|---|---|\n"+
		"| rubric levels (3) | %.3f | %.3f to %.3f |\n| grades (5) | %.3f | %.3f to %.3f |\n| joint scale (15; Stage 4's measure) | %.3f | %.3f to %.3f |\n\n"+
		"| | |\n|---|---|\n| identical grades | %d of %d |\n| sigma_r = sd(r1 - r2) / sqrt 2 | %.3f |\n\n",
		r.Rubric, r.RubricLo, r.RubricHi, r.Grade, r.GradeLo, r.GradeHi, r.Kappa, r.Lo, r.Hi, r.Exact, r.Pairs, r.SigmaR)
	verdict := "meet"
	if !r.Pass {
		verdict = "do not both meet"
	}
	fmt.Fprintf(&b, "The rubric and grade estimates %s the target of %.2f (restated in Stage 5: each scale on its own, not the joint scale); "+
		"the intervals are published with them.", verdict, V3Target)
	if r.Small {
		b.WriteString(" With fewer than 200 pairs the interval is wider than the plan assumed.")
	}
	fmt.Fprintf(&b, "\n\nsigma_r replaces the placeholder 0.15 in the score's bootstrap (score.SigmaR10) as a new method version.\n\n## Strata\n\n")
	names := make([]string, 0, len(r.ByStratum))
	for k := range r.ByStratum {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		fmt.Fprintf(&b, "- %s: %d\n", k, r.ByStratum[k])
	}
	fmt.Fprintf(&b, "\n## Full-level disagreements (worked examples for the method paper)\n\n")
	if len(r.FullLevel) == 0 {
		b.WriteString("None.\n")
	}
	for _, p := range r.FullLevel {
		fmt.Fprintf(&b, "- pair %d (%s): %s rubric %.1f E%.0f; %s rubric %.1f E%.0f. %s %s\n", p.Position, p.Stratum, r.A, p.RubricA, p.GradeA,
			r.B, p.RubricB, p.GradeB, mdCell(p.NoteA), mdCell(p.NoteB))
	}
	return b.String()
}
