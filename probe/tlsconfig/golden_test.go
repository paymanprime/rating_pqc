package tlsconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

type goldenLists struct {
	SupportedGroups []string `json:"supported_groups"`
	KeyShare        []string `json:"key_share"`
}

func hexList(v []uint16) []string {
	out := []string{}
	for _, x := range v {
		out = append(out, fmt.Sprintf("%04X", x))
	}
	return out
}

func loadGolden(t *testing.T) map[string]*goldenLists {
	t.Helper()
	raw, err := os.ReadFile("testdata/golden_hello.json")
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	entry, ok := all[runtime.Version()]
	if !ok {
		return nil
	}
	var g map[string]*goldenLists
	if err := json.Unmarshal(entry, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

// observe captures the hello of every pinned probe and of Go's default client.
func observe(t *testing.T) map[string]Hello {
	t.Helper()
	obs := map[string]Hello{}
	for _, p := range Probes {
		h, err := Capture(context.Background(), p.ClientConfig("golden.test"))
		if err != nil && len(h.SupportedGroups) != 0 {
			t.Fatalf("%s: %v", p.Name, err)
		}
		obs[p.Name] = h
	}
	return obs
}

// writeObserved saves what this toolchain sent, so a reviewer can compare a new
// toolchain's bytes with the table before committing its golden entry.
func writeObserved(t *testing.T, obs map[string]Hello) {
	h, _ := Capture(context.Background(), defaultClient())
	out := map[string]any{"go": runtime.Version(), "mutation_build": mutationBuild, "GODEBUG": os.Getenv("GODEBUG")}
	for name, o := range obs {
		out[name] = goldenLists{hexList(o.SupportedGroups), hexList(o.KeyShares)}
	}
	out["go_default_unpinned_recorded_only"] = goldenLists{hexList(h.SupportedGroups), hexList(h.KeyShares)}
	b, _ := json.MarshalIndent(out, "", "  ")
	t.Logf("observed ClientHello lists:\n%s", b)
	if dir := os.Getenv("PQR_GOLDEN_OUT"); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
		name := "observed-" + runtime.Version()
		if mutationBuild {
			name += "-mutation"
		}
		if err := os.WriteFile(filepath.Join(dir, name+".json"), b, 0o644); err != nil {
			t.Error(err)
		}
	}
}

// TestGoldenClientHello fails when the bytes of any pinned probe's ClientHello
// change: a new toolchain, a dropped //go:debug line, or an edited probe.
func TestGoldenClientHello(t *testing.T) {
	if mutationBuild {
		t.Skip("mutation build: see TestMutationIsDetected")
	}
	if strings.Contains(os.Getenv("GODEBUG"), "tlsdemote256ecc") {
		t.Fatal("GODEBUG in the environment overrides the pinned setting; unset it")
	}
	obs := observe(t)
	writeObserved(t, obs)
	golden := loadGolden(t)
	if golden == nil {
		t.Fatalf("no golden entry for %s: review the observed lists above and add an entry to testdata/golden_hello.json", runtime.Version())
	}
	for _, p := range Probes {
		t.Run(p.Name, func(t *testing.T) {
			want, ok := golden[p.Name]
			if !ok {
				t.Fatalf("golden entry has no %s", p.Name)
			}
			got := obs[p.Name]
			if want == nil {
				if len(got.SupportedGroups) != 0 {
					t.Fatalf("expected no usable groups on %s, got %v", runtime.Version(), hexList(got.SupportedGroups))
				}
				return
			}
			if g := hexList(got.SupportedGroups); !slices.Equal(g, want.SupportedGroups) {
				t.Errorf("supported_groups = %v, want %v", g, want.SupportedGroups)
			}
			if g := hexList(got.KeyShares); !slices.Equal(g, want.KeyShare) {
				t.Errorf("key_share = %v, want %v", g, want.KeyShare)
			}
		})
	}
}
