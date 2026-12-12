//go:build race

package convert

// The race detector's runtime cannot run under an address-space limit.
const raceEnabled = true
