package app

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The blind view: a grader sees the claim and the evidence, never the
// queue's grade or the other grader's; grades are final; an outside grader
// is confined to this view.
func TestV3Blind(t *testing.T) {
	w := newWorld(t)
	signer := w.as(w.person("signer"))
	must(t, signer.get("/staff/v3"), http.StatusOK, "V3-RUN", "/staff/v3/pairs/"+w.ids["v3A"])
	page := signer.get("/staff/v3/pairs/" + w.ids["v3A"])
	must(t, page, http.StatusOK, "Pair 1 of 1", "answer</h3>", "Rubric level")
	for _, leak := range []string{"V3-QUEUE-NOTE", "V3-OTHER-NOTE", "consultant@"} {
		if strings.Contains(page.body, leak) {
			t.Errorf("the blind view shows %s", leak)
		}
	}
	must(t, signer.post("/staff/v3/pairs/"+w.ids["v3A"], url.Values{"rubric": {"0.7"}, "grade": {"1"}}), http.StatusBadRequest, "rubric level")
	must(t, signer.post("/staff/v3/pairs/"+w.ids["v3A"], url.Values{"rubric": {"1"}, "grade": {"3"}}), http.StatusBadRequest, "E0, E1 or E2")
	must(t, signer.post("/staff/v3/pairs/"+w.ids["v3A"], url.Values{"rubric": {"0.5"}, "grade": {"2"}, "note": {"partly: no dates"}}),
		http.StatusSeeOther, "last+pair")
	must(t, signer.post("/staff/v3/pairs/"+w.ids["v3A"], url.Values{"rubric": {"1"}, "grade": {"2"}}), http.StatusBadRequest, "final")
	must(t, signer.get("/staff/v3/pairs/"+w.ids["v3A"]), http.StatusOK, "You graded this pair: rubric 0.5, E2")
	var n int
	w.su.QueryRow(`SELECT count(*) FROM pqr.v3_grade WHERE pair_id = $1 AND grader = 'signer:`+signerEmail+`'`, w.ids["v3A"]).Scan(&n) //nolint:errcheck
	if n != 1 {
		t.Errorf("%d grades", n)
	}
	// The outside grader may use this view only.
	w.s.V3Graders = map[string]bool{signerEmail: true}
	r := signer.get("/staff/")
	if r.code != http.StatusSeeOther || r.loc != "/staff/v3" {
		t.Errorf("the queue for a V3-only grader: %d %s", r.code, r.loc)
	}
	must(t, signer.get("/staff/v3"), http.StatusOK)
	must(t, signer.post("/staff/contradictions/"+w.ids["v3A"], url.Values{}), http.StatusForbidden)
}
