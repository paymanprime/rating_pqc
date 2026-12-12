// Package panel is the regression panel (Stage 2 plan, "The regression
// panel"): 500 public endpoints, six fields each, compared between two runs of
// the production prober (A/A, natural churn) and between production and a
// candidate (A/B). The candidate is blocked if its difference rate exceeds
// the A/A rate by more than 0.5 percentage points (rule 1), or if one
// transition appears on three or more endpoints and neither the A/A run nor
// C's written explanation accounts for it (rule 2).
package panel

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// The six fields compared per endpoint.
const (
	FieldVersion = "version" // P1a's TLS version
	FieldGroup   = "group"   // P1a's group
	FieldP4      = "p4"      // the P4 class
	FieldDrop    = "drop"    // the drop test's pattern from this run
	FieldDraft   = "draft"   // the draft hybrid accepted
	FieldChain   = "chain"   // the chain class
)

// Fields are compared in this order.
var Fields = []string{FieldVersion, FieldGroup, FieldP4, FieldDrop, FieldDraft, FieldChain}

// SharedFields are the ones R0 produces: on the panel's first use the R0
// prober has no baseline for the others (Stage 2 plan, "The panel on first use").
var SharedFields = []string{FieldVersion, FieldGroup, FieldChain}

// NewFields are the fields R0.1 adds.
var NewFields = []string{FieldP4, FieldDrop, FieldDraft}

// Run is one run's observations: host, then field, then value.
type Run map[string]map[string]string

// Transition is one field changing from one value to another.
type Transition struct {
	Field, From, To string
}

func (t Transition) String() string { return fmt.Sprintf("%s: %s -> %s", t.Field, t.From, t.To) }

// Difference is one field that differs on one endpoint.
type Difference struct {
	Host string
	Transition
}

// Diff lists the differences between two runs over fields, for hosts both
// runs observed, and the number of observations compared.
func Diff(a, b Run, fields []string) (diffs []Difference, observations int) {
	hosts := make([]string, 0, len(a))
	for h := range a {
		if _, ok := b[h]; ok {
			hosts = append(hosts, h)
		}
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		for _, f := range fields {
			observations++
			x, y := a[h][f], b[h][f]
			if x != y {
				diffs = append(diffs, Difference{h, Transition{f, x, y}})
			}
		}
	}
	return diffs, observations
}

// Threshold is rule 1's: 0.5 percentage points of the observations (15 of
// 3,000; 7 of 1,500).
func Threshold(observations int) int { return int(math.Floor(float64(observations) * 0.005)) }

// RepeatThreshold is rule 2's: the same transition on this many endpoints.
const RepeatThreshold = 3

// Margin makes a result within this distance of a threshold borderline:
// a third run decides, by majority.
const Margin = 3

// Repeat is a transition seen on several endpoints in A/B.
type Repeat struct {
	Transition
	Hosts     []string
	InAA      bool   // the same transition appears in the A/A run: real-world churn
	Explained string // C's explanation from the change log, if any
}

// Decision is the panel's verdict and everything the release record lists.
type Decision struct {
	Fields       []string
	Observations int
	DAA, DAB     int
	Threshold    int
	Rule1Blocked bool
	Repeats      []Repeat // transitions on RepeatThreshold or more endpoints in A/B
	Rule2Blocked bool
	Borderline   bool
	Blocked      bool
	Differences  []Difference // every A/B difference, explained or not
	Notes        []string
}

// Decide applies both rules. aa1 and aa2 are the production prober's two
// runs, a and b production and the candidate, interleaved per endpoint.
// explained maps transitions to C's written explanation.
func Decide(aa1, aa2, a, b Run, fields []string, explained map[Transition]string) Decision {
	daa, obsAA := Diff(aa1, aa2, fields)
	dab, obs := Diff(a, b, fields)
	d := Decision{Fields: fields, Observations: obs, DAA: len(daa), DAB: len(dab), Threshold: Threshold(obs), Differences: dab}
	if obsAA != obs {
		d.Notes = append(d.Notes, fmt.Sprintf("A/A compared %d observations and A/B %d: hosts missing from a run are left out", obsAA, obs))
	}
	excess := d.DAB - d.DAA
	d.Rule1Blocked = excess > d.Threshold
	d.Borderline = abs(excess-d.Threshold) <= Margin
	d.Repeats, d.Rule2Blocked = repeats(dab, daa, explained)
	for _, r := range d.Repeats {
		if !r.InAA && r.Explained == "" && len(r.Hosts) == RepeatThreshold {
			d.Borderline = true // one endpoint fewer and rule 2 would not apply
		}
	}
	for _, t := range unexplainedNear(dab, daa, explained) {
		d.Notes = append(d.Notes, "one endpoint short of rule 2: "+t.String())
		d.Borderline = true
	}
	d.Blocked = d.Rule1Blocked || d.Rule2Blocked
	return d
}

func repeats(dab, daa []Difference, explained map[Transition]string) ([]Repeat, bool) {
	seen := map[Transition]bool{}
	for _, x := range daa {
		seen[x.Transition] = true
	}
	by := map[Transition][]string{}
	for _, x := range dab {
		by[x.Transition] = append(by[x.Transition], x.Host)
	}
	var out []Repeat
	blocked := false
	for t, hosts := range by {
		if len(hosts) < RepeatThreshold {
			continue
		}
		r := Repeat{Transition: t, Hosts: hosts, InAA: seen[t], Explained: explained[t]}
		if !r.InAA && r.Explained == "" {
			blocked = true
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].Hosts) != len(out[j].Hosts) {
			return len(out[i].Hosts) > len(out[j].Hosts)
		}
		return out[i].String() < out[j].String()
	})
	return out, blocked
}

// unexplainedNear lists transitions one endpoint short of rule 2, not seen in
// A/A and not explained: borderline.
func unexplainedNear(dab, daa []Difference, explained map[Transition]string) []Transition {
	seen := map[Transition]bool{}
	for _, x := range daa {
		seen[x.Transition] = true
	}
	n := map[Transition]int{}
	for _, x := range dab {
		n[x.Transition]++
	}
	var out []Transition
	for t, k := range n {
		if k == RepeatThreshold-1 && !seen[t] && explained[t] == "" {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// FirstUse is the panel's verdict for R0.1, whose new fields R0 does not
// produce: the shared fields are compared as usual (R0 against R0 for A/A,
// R0 against the candidate for A/B); the new fields have no baseline, so the
// candidate runs twice and its own difference rate on them must be no more
// than R0's A/A churn rate plus 0.5 percentage points. Rule 2 applies to
// both halves unchanged.
type FirstUse struct {
	Shared Decision
	// New fields: the candidate against itself.
	NewObservations int
	NewDiffs        []Difference
	AllowedRate     float64 // R0's A/A rate on the shared fields plus 0.005
	NewRate         float64
	NewRule1Blocked bool
	NewRepeats      []Repeat
	NewRule2Blocked bool
	Blocked         bool
	Borderline      bool
}

// DecideFirstUse applies the first-use rule. r0a1 and r0a2 are R0's A/A
// runs, r0 and c1 the A/B pair, c1 and c2 the candidate's two runs.
func DecideFirstUse(r0a1, r0a2, r0, c1, c2 Run, explained map[Transition]string) FirstUse {
	f := FirstUse{Shared: Decide(r0a1, r0a2, r0, c1, SharedFields, explained)}
	aaRate := 0.0
	if f.Shared.Observations > 0 {
		aaRate = float64(f.Shared.DAA) / float64(f.Shared.Observations)
	}
	f.AllowedRate = aaRate + 0.005
	f.NewDiffs, f.NewObservations = Diff(c1, c2, NewFields)
	if f.NewObservations > 0 {
		f.NewRate = float64(len(f.NewDiffs)) / float64(f.NewObservations)
	}
	f.NewRule1Blocked = f.NewRate > f.AllowedRate
	f.NewRepeats, f.NewRule2Blocked = repeats(f.NewDiffs, nil, explained)
	allowed := f.AllowedRate * float64(f.NewObservations)
	f.Borderline = f.Shared.Borderline || math.Abs(float64(len(f.NewDiffs))-allowed) <= Margin
	f.Blocked = f.Shared.Blocked || f.NewRule1Blocked || f.NewRule2Blocked
	return f
}

// Record renders the release record: the verdict and every A/B difference.
func (d Decision) Record(title string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## %s\n\n", title)
	verdict := "passes"
	if d.Blocked {
		verdict = "**blocks the candidate**"
	}
	fmt.Fprintf(&b, "Fields: %s. Observations per run: %d.\n\n", strings.Join(d.Fields, ", "), d.Observations)
	fmt.Fprintf(&b, "- Rule 1: d_AB %d - d_AA %d = %d against a threshold of %d: %s.\n", d.DAB, d.DAA, d.DAB-d.DAA, d.Threshold, blocks(d.Rule1Blocked))
	fmt.Fprintf(&b, "- Rule 2: %d transition(s) on %d or more endpoints: %s.\n", len(d.Repeats), RepeatThreshold, blocks(d.Rule2Blocked))
	if d.Borderline {
		b.WriteString("- Borderline: a third run is needed; the majority decides.\n")
	}
	fmt.Fprintf(&b, "\nThe panel %s.\n", verdict)
	for _, n := range d.Notes {
		fmt.Fprintf(&b, "\nNote: %s\n", n)
	}
	if len(d.Repeats) > 0 {
		b.WriteString("\n| Transition | Endpoints | In A/A | Explanation |\n|---|---|---|---|\n")
		for _, r := range d.Repeats {
			fmt.Fprintf(&b, "| %s | %d | %v | %s |\n", r.String(), len(r.Hosts), r.InAA, r.Explained)
		}
	}
	b.WriteString("\n| Endpoint | Field | A | B |\n|---|---|---|---|\n")
	for _, x := range d.Differences {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", x.Host, x.Field, x.From, x.To)
	}
	return b.String()
}

func blocks(b bool) string {
	if b {
		return "blocks"
	}
	return "passes"
}
