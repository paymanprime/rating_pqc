package monitor

import "github.com/lib/pq"

func pqArray(s []string) any   { return pq.Array(s) }
func pqFloats(f []float64) any { return pq.Array(f) }
