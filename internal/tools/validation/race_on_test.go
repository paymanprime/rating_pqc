//go:build race

package validation

// The race detector slows the V5 pre-run tenfold; it runs fewer perturbations there.
const raceEnabled = true
