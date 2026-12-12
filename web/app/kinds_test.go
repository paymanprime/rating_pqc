package app

import (
	"testing"

	"github.com/paymanprime/rating_pqc/ratings"
)

// The grading queue asks the worker to re-score by job name; the ratings
// package handles it.
func TestRescoreKindMatchesRatings(t *testing.T) {
	if KindRescoreSupplier != ratings.KindRescoreSupplier {
		t.Fatalf("web/app queues %q, ratings handles %q", KindRescoreSupplier, ratings.KindRescoreSupplier)
	}
}
