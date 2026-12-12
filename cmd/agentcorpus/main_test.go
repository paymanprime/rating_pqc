package main

import (
	"os"
	"testing"
)

func TestUsage(t *testing.T) {
	os.Unsetenv("PQR_MODEL_KEY")
	if got := run([]string{"-dir", "../../agent/corpus"}); got != 2 {
		t.Errorf("without a model: %d, want 2", got)
	}
	if got := run([]string{"-nosuchflag"}); got != 2 {
		t.Errorf("bad flag: %d", got)
	}
}
