//go:build pqr_mutation

package tlsconfig

import (
	"context"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const mutationBuild = true

// TestMutationIsDetected proves the golden test can fail. This build leaves out
// the //go:debug tlsdemote256ecc=0 line, so on the pinned toolchain P1a must send
// different lists from its golden entry. CI runs it with -tags pqr_mutation.
func TestMutationIsDetected(t *testing.T) {
	if !strings.HasPrefix(runtime.Version(), "go1.27") {
		t.Skipf("the demotion exists from Go 1.27.5; running %s", runtime.Version())
	}
	golden := loadGolden(t)
	if golden == nil || golden["P1a"] == nil {
		t.Fatalf("no golden P1a entry for %s", runtime.Version())
	}
	h, err := Capture(context.Background(), P1a.ClientConfig("golden.test"))
	if err != nil {
		t.Fatal(err)
	}
	writeObserved(t, map[string]Hello{"P1a": h})
	same := slices.Equal(hexList(h.SupportedGroups), golden["P1a"].SupportedGroups) &&
		slices.Equal(hexList(h.KeyShares), golden["P1a"].KeyShare)
	if same {
		t.Fatal("without the //go:debug line P1a still matches its golden entry: the golden test could not catch the demotion")
	}
	if err := CheckOrder(context.Background()); err == nil {
		t.Fatal("without the //go:debug line CheckOrder passed: the prober's start-up check could not catch the demotion")
	} else {
		t.Logf("CheckOrder caught it: %v", err)
	}
}
