package data

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestSpecMatchesRoutes: every route is in openapi.json with its
// operationId, and nothing else is.
func TestSpecMatchesRoutes(t *testing.T) {
	var spec struct {
		OpenAPI string                               `json:"openapi"`
		Paths   map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(Spec, &spec); err != nil {
		t.Fatal(err)
	}
	if spec.OpenAPI != "3.1.0" {
		t.Errorf("openapi %q", spec.OpenAPI)
	}
	seen := map[string]bool{}
	for _, rt := range (&Server{}).Routes() {
		op, ok := spec.Paths[rt.Path][strings.ToLower(rt.Method)]
		if !ok {
			t.Errorf("%s %s is not in the specification", rt.Method, rt.Path)
			continue
		}
		if op["operationId"] != rt.Op {
			t.Errorf("%s %s: operationId %v, want %s", rt.Method, rt.Path, op["operationId"], rt.Op)
		}
		seen[rt.Path] = true
	}
	for p := range spec.Paths {
		if !seen[p] {
			t.Errorf("%s is in the specification but not served", p)
		}
	}
}
