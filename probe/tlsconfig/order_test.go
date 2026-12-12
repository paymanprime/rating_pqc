package tlsconfig

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckOrder(t *testing.T) {
	if mutationBuild {
		t.Skip("the mutation build leaves the pin out on purpose")
	}
	if err := CheckOrder(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// pinnedTests are the packages whose tests make real handshakes through these
// configurations; they pin the same order as the binaries.
var pinnedTests = []string{"probe/tlsprobe", "probe/prober", "lab", "freecheck", "web/site", "web/responder", "probe/tlsconfig", "probe/hello", "probe/policy", "probe/codecprobe", "probe/record", "internal/tools/panel", "internal/tools/v1b", "probe/mailprobe", "probe/oidcprobe", "probe/e4tls", "verify/e4", "offline"}

// A command's tests (such as cmd/pqr-evidence's) run under the binary's own pin:
// Go refuses a second //go:debug for the same setting in a main package.

// TestEveryBinaryPins fails when a command under cmd/ or a handshake test
// package lacks the //go:debug tlsdemote256ecc=0 line: built with Go 1.27, it
// would send or prefer groups in an order nobody reviewed.
func TestEveryBinaryPins(t *testing.T) {
	root := filepath.Join("..", "..")
	entries, err := os.ReadDir(filepath.Join(root, "cmd"))
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, "cmd", e.Name())
		if !isMain(t, dir) {
			continue
		}
		checkPin(t, filepath.Join(dir, "godebug_go127.go"), "package main")
		checked++
	}
	if checked < 10 {
		t.Fatalf("found only %d commands under cmd/", checked)
	}
	for _, p := range pinnedTests {
		matches, _ := filepath.Glob(filepath.Join(root, p, "godebug_go127*_test.go"))
		if len(matches) != 1 {
			t.Errorf("%s: want one godebug_go127*_test.go, found %v", p, matches)
			continue
		}
		checkPin(t, matches[0], "package ")
	}
}

func isMain(t *testing.T, dir string) bool {
	files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "\npackage main\n") || strings.HasPrefix(string(b), "package main\n") {
			return true
		}
	}
	return false
}

func checkPin(t *testing.T, path, pkg string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Errorf("missing pin: %v", err)
		return
	}
	s := string(b)
	for _, want := range []string{"//go:build go1.27", "\n//go:debug tlsdemote256ecc=0\n", "\n" + pkg} {
		if !strings.Contains(s, want) {
			t.Errorf("%s: no %q", path, strings.TrimSpace(want))
		}
	}
}
