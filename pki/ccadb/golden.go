package ccadb

import (
	_ "embed"
	"encoding/json"
)

//go:embed golden.json
var goldenJSON []byte

// GoldenExamples returns the named examples from the Stage 0 plan. They are data
// so that a reviewed change can add or correct one.
func GoldenExamples() []Golden {
	var g []Golden
	if err := json.Unmarshal(goldenJSON, &g); err != nil {
		panic(err)
	}
	return g
}
