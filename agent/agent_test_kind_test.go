package agent

import (
	"testing"

	"github.com/paymanprime/rating_pqc/evidence"
)

func TestKindNamedTwice(t *testing.T) {
	if evidence.KindAgentExtract != KindExtract {
		t.Fatal("evidence.KindAgentExtract differs from agent.KindExtract")
	}
}
