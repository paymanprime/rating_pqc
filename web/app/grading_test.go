package app

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/paymanprime/rating_pqc/grading"
)

const analystEmail = "analyst@rating.example"

// TestAnalystAndDoubleGrading (Stage 5, O-2): the analyst grades the queue
// and nothing else; an analyst's grade that would move a band waits for a
// signer, who approves it or returns it; a grade the keyed hash picks joins
// the double-grading run, where a signer, not the analyst, grades it again,
// blind; the weekly review reads the pair.
func TestAnalystAndDoubleGrading(t *testing.T) {
	w := newWorld(t)
	w.s.Staff.Allowed[analystEmail] = true
	w.s.Analysts = map[string]bool{analystEmail: true}
	analyst := w.as(principal{name: "analyst", group: gSt, email: analystEmail})
	signer := w.as(w.person("signer"))
	qSA, qX := w.ids["qSA"], w.ids["qX"]
	// A sample key that picks qX and not qSA, found by trying keys: the
	// graders cannot know it; the test must.
	for i := 0; ; i++ {
		k := []byte(fmt.Sprintf("sample-key-%d", i))
		if grading.Selected(k, qX, grading.Rate) && !grading.Selected(k, qSA, grading.Rate) {
			w.s.SampleKey = k
			break
		}
	}

	// The analyst sees the queue and grades; the rest is the signer's.
	must(t, analyst.get("/staff/"), http.StatusOK, "/staff/items/"+qSA)
	mustNot(t, analyst.get("/staff/"), "contradictions wait", "Blind grading")
	if r := analyst.get("/staff/contradictions"); r.code != http.StatusSeeOther || r.loc != "/staff/" {
		t.Errorf("an analyst reached the contradictions: %d %s", r.code, r.loc)
	}
	if r := analyst.get("/staff/v3"); r.code != http.StatusSeeOther {
		t.Errorf("an analyst reached the blind view: %d", r.code)
	}
	must(t, analyst.post("/staff/items/"+qSA, url.Values{"action": {"confirm"}}), http.StatusForbidden)
	must(t, analyst.post("/staff/items/"+qSA, url.Values{"action": {"approve"}}), http.StatusForbidden)

	// A grade that moves a band is held, whatever the analyst sends.
	w.s.Impact = func(ctx context.Context, id string, rubric float64, grade int) ([]BandChange, error) {
		if id == qSA {
			return []BandChange{{From: "E", To: "D"}}, nil
		}
		return nil, nil
	}
	must(t, analyst.post("/staff/items/"+qSA, url.Values{"rubric": {"1"}, "grade": {"2"}, "passage": {"p2 l4"}, "reason": {"dated plan", "x"}, "confirm": {"1"}}),
		http.StatusSeeOther, "Held+for+a+signer")
	var state, heldBy string
	_ = w.su.QueryRow(`SELECT state, coalesce(held_by, '') FROM pqr.grade_queue WHERE id = $1`, qSA).Scan(&state, &heldBy)
	if state != "queued" || heldBy != analystEmail {
		t.Fatalf("held: %s %s", state, heldBy)
	}
	must(t, analyst.get("/staff/items/"+qSA), http.StatusOK, "A signer approves it or returns it")
	must(t, analyst.post("/staff/items/"+qSA, url.Values{"rubric": {"0"}, "grade": {"0"}, "reason": {"again"}}), http.StatusBadRequest, "waits for a signer")
	must(t, signer.get("/staff/"), http.StatusOK, "grades that move a band", analystEmail)
	must(t, signer.post("/staff/items/"+qSA, url.Values{"action": {"return"}}), http.StatusBadRequest, "reason")
	must(t, signer.post("/staff/items/"+qSA, url.Values{"action": {"return"}, "reason": {"the plan is undated"}}), http.StatusSeeOther)
	_ = w.su.QueryRow(`SELECT state, coalesce(held_by, '') FROM pqr.grade_queue WHERE id = $1`, qSA).Scan(&state, &heldBy)
	if state != "queued" || heldBy != "" {
		t.Fatalf("returned: %s %q", state, heldBy)
	}
	must(t, analyst.post("/staff/items/"+qSA, url.Values{"rubric": {"0.5"}, "grade": {"1"}, "passage": {"p2"}, "reason": {"undated plan"}}),
		http.StatusSeeOther, "Held")
	must(t, signer.post("/staff/items/"+qSA, url.Values{"action": {"approve"}}), http.StatusSeeOther, "Approved")
	var gradedBy, approvedBy string
	var confirmed bool
	_ = w.su.QueryRow(`SELECT state, graded_by, approved_by, band_change_confirmed FROM pqr.grade_queue WHERE id = $1`, qSA).
		Scan(&state, &gradedBy, &approvedBy, &confirmed)
	if state != "graded" || gradedBy != analystEmail || approvedBy != signerEmail || !confirmed {
		t.Errorf("approved: %s %s %s %v", state, gradedBy, approvedBy, confirmed)
	}

	// A grade that moves nothing applies at once; qX is in the sample.
	must(t, analyst.post("/staff/items/"+qX, url.Values{"rubric": {"1"}, "grade": {"1"}, "passage": {"answer"}, "reason": {"specific statement"}}),
		http.StatusSeeOther, "Graded")
	var pair, stratum string
	if err := w.su.QueryRow(`SELECT id::text, stratum FROM pqr.v3_pair WHERE run = 'double' AND queue_id = $1`, qX).Scan(&pair, &stratum); err != nil || stratum != analystEmail {
		t.Fatalf("qX not in the sample: %v %s", err, stratum)
	}
	var n int
	_ = w.su.QueryRow(`SELECT count(*) FROM pqr.v3_pair WHERE run = 'double' AND queue_id = $1`, qSA).Scan(&n)
	if n != 0 {
		t.Error("qSA, not picked by the key, is in the sample")
	}
	// The pair cannot be added by hand outside a grader's own grade.
	if _, err := w.grader.Exec(`SELECT pqr.double_grade_add($1)`, qSA); err != nil {
		t.Fatal(err)
	}
	_ = w.su.QueryRow(`SELECT count(*) FROM pqr.v3_pair WHERE run = 'double'`).Scan(&n)
	if n != 1 {
		t.Errorf("%d pairs in the double run", n)
	}

	// The signer grades it again, blind: the analyst's grade is not shown.
	page := signer.get("/staff/v3/pairs/" + pair)
	must(t, page, http.StatusOK, "Rubric level")
	mustNot(t, page, "specific statement", analystEmail)
	must(t, signer.post("/staff/v3/pairs/"+pair, url.Values{"rubric": {"0.5"}, "grade": {"1"}}), http.StatusSeeOther)
	// The analyst may not grade their own pair, even by posting.
	w.s.Analysts = map[string]bool{}
	must(t, analyst.post("/staff/v3/pairs/"+pair, url.Values{"rubric": {"1"}, "grade": {"1"}}), http.StatusBadRequest, "did not grade it first")

	// The weekly review reads the pair: one pair is too few, and is pooled.
	j := &grading.Jobs{DB: w.app}
	wk, err := j.Review(context.Background(), grading.Monday(w.s.now()).AddDate(0, 0, 7))
	if err != nil || wk == nil || wk.Pairs != 1 || wk.Agreement != nil {
		t.Fatalf("review: %+v %v", wk, err)
	}
}
