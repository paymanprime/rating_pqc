//go:build race

package app

// The race detector slows the server's code several times over.
const raceSlowdown = 4
