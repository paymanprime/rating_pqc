package app

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/tenancy"
)

// The signer and verified grades (Stage 4): a proposal that moves a band is
// confirmed, never edited; a sampled applied grade is reviewed or declined,
// and a declined one goes back to be graded by hand; X2's independent
// assessment is recorded as E4 only when the report meets the model's
// conditions.
func TestSignerAndVerifiedGrades(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	SA, SX := w.sup[gSA], w.sup[gSX]
	verify := func(sup, answer, art, summary string, queue, sample bool) string {
		t.Helper()
		var v, q string
		if err := w.su.QueryRow(`INSERT INTO pqr.verification (supplier_id, artefact_id, answer_id, question_id, kind, verifier, input_sha256,
			passed, grade, rubric, summary, findings) VALUES ($1, NULLIF($2, '')::uuid, $3, 'L1', 'cbom', 'cbom/1', 'h2', true, 3, 1, $4,
			'[{"Kind": "omission", "Endpoint": "api.example:443", "Detail": "observed P-256; not in the CBOM"}]') RETURNING id::text`,
			sup, art, answer, summary).Scan(&v); err != nil {
			t.Fatal(err)
		}
		err := tenancy.Tx(ctx, w.app, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			return tx.QueryRow(`SELECT pqr.grade_verified($1, $2, $3)::text`, v, queue, sample).Scan(&q)
		})
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	state := func(q string) (st string, confirmed bool) {
		t.Helper()
		if err := w.su.QueryRow(`SELECT state, band_change_confirmed FROM pqr.grade_queue WHERE id = $1`, q).Scan(&st, &confirmed); err != nil {
			t.Fatal(err)
		}
		return
	}
	signer := w.as(w.person("signer"))

	// A proposal that would move a band: shown with the verifier's findings; confirmed.
	q := verify(SA, w.ids["aSA"], w.ids["fSA"], "ACMEPAY-CBOM-PROPOSAL", true, false)
	if q != w.ids["qSA"] {
		t.Fatalf("the proposal took %s, want the open item %s", q, w.ids["qSA"])
	}
	must(t, signer.get("/staff/"), http.StatusOK, "cbom/1: confirm, it moves a band")
	must(t, signer.get("/staff/items/"+q), http.StatusOK, "ACMEPAY-CBOM-PROPOSAL", "observed P-256; not in the CBOM", "Proposed grade", "Confirm the grade")
	must(t, signer.post("/staff/items/"+q, url.Values{"rubric": {"1"}, "grade": {"2"}, "reason": {"r"}, "passage": {"p"}}), http.StatusBadRequest, "confirmed or declined")
	must(t, signer.post("/staff/items/"+q, url.Values{"action": {"confirm"}}), http.StatusSeeOther, "Confirmed")
	if st, ok := state(q); st != "graded" || !ok {
		t.Errorf("confirmed: %s %v", st, ok)
	}
	must(t, signer.post("/staff/items/"+q, url.Values{"action": {"confirm"}}), http.StatusBadRequest, "decided already")

	// A sampled applied grade: listed for review; declined, it goes back to the queue.
	q = verify(SX, w.ids["aXL1"], "", "XMAIL-CBOM-APPLIED", false, true)
	must(t, signer.get("/staff/"), http.StatusOK, "sampled for review", q)
	must(t, signer.get("/staff/items/"+q), http.StatusOK, "XMAIL-CBOM-APPLIED", "in the review sample", "The grade stands")
	must(t, signer.post("/staff/items/"+q, url.Values{"action": {"decline"}}), http.StatusBadRequest, "reason for declining")
	must(t, signer.post("/staff/items/"+q, url.Values{"action": {"decline"}, "reason": {"the CBOM names an old product version"}}), http.StatusSeeOther, "back+in+the+queue")
	if st, _ := state(q); st != "superseded" {
		t.Errorf("declined: %s", st)
	}
	var n int
	w.su.QueryRow(`SELECT count(*) FROM pqr.grade_queue WHERE answer_id = $1 AND state = 'queued' AND source = 'signer'`, w.ids["aXL1"]).Scan(&n) //nolint:errcheck
	if n != 1 {
		t.Errorf("%d items back in the queue", n)
	}

	// X2: an independent report is E4; a self-assessment is refused as E4.
	var a, x2 string
	if err := w.su.QueryRow(`INSERT INTO pqr.answer (supplier_id, question_id, body, status, submitted_at) VALUES ($1, 'X2', 'ACMEPAY-X2', 'submitted', now())
		RETURNING id::text`, SA).Scan(&a); err != nil {
		t.Fatal(err)
	}
	if err := w.su.QueryRow(`INSERT INTO pqr.grade_queue (supplier_id, answer_id, question_id) VALUES ($1, $2, 'X2') RETURNING id::text`, SA, a).Scan(&x2); err != nil {
		t.Fatal(err)
	}
	must(t, signer.get("/staff/items/"+x2), http.StatusOK, "Independent assessment (E4)", "Record the assessment")
	form := url.Values{"action": {"assess"}, "assessor": {"Example Assurance Ltd"}, "date": {"2026-11-20"}, "scope": {"Acmepay Payments API 4.2"},
		"product": {"Acmepay Payments API"}, "level": {"3"}}
	must(t, signer.post("/staff/items/"+x2, form), http.StatusOK, "cannot be E4", "at most as E2")
	form.Set("independent", "1")
	must(t, signer.post("/staff/items/"+x2, form), http.StatusSeeOther, "Recorded+X2+as+E4")
	var src, assessor string
	var grade int
	if err := w.su.QueryRow(`SELECT source, assessor, grade FROM pqr.grade_queue WHERE id = $1`, x2).Scan(&src, &assessor, &grade); err != nil {
		t.Fatal(err)
	}
	if src != "assessor" || assessor != "Example Assurance Ltd" || grade != 4 {
		t.Errorf("%s %s %d", src, assessor, grade)
	}
	w.su.QueryRow(`SELECT count(*) FROM pqr.verification WHERE answer_id = $1 AND kind = 'pqcmm' AND passed`, a).Scan(&n) //nolint:errcheck
	if n != 1 {
		t.Errorf("%d PQCMM verifications", n)
	}
}

// The agent's proposals sit beside the pages; the signer starts from one,
// or rejects it, and only the signer's decision becomes a grade.
func TestSignerAndAgentProposals(t *testing.T) {
	w := newWorld(t)
	SA := w.sup[gSA]
	var run, p1, p2 string
	if err := w.su.QueryRow(`INSERT INTO pqr.agent_run (supplier_id, artefact_id, model, prompt, input_sha256) VALUES ($1, $2, 'test-model', 'extract/1', 'h')
		RETURNING id::text`, SA, w.ids["fSA"]).Scan(&run); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*string{&p1, &p2} {
		if err := w.su.QueryRow(`INSERT INTO pqr.agent_proposal (run_id, supplier_id, artefact_id, question_id, rubric, grade, quotes, reason)
			VALUES ($1, $2, $3, 'L1', 0.5, 1, '["AGENT-QUOTE: an inventory exists for some components"]', 'AGENT-REASON partial inventory') RETURNING id::text`,
			run, SA, w.ids["fSA"]).Scan(p); err != nil {
			t.Fatal(err)
		}
	}
	signer := w.as(w.person("signer"))
	q := w.ids["qSA"]
	must(t, signer.get("/staff/items/"+q), http.StatusOK, "The agent's proposals", "AGENT-QUOTE", "test-model", "Start from this proposal")
	page := signer.get("/staff/items/" + q + "?proposal=" + p1)
	must(t, page, http.StatusOK, "Filled in from the agent", `value="`+p1+`"`, "AGENT-REASON partial inventory")
	must(t, signer.post("/staff/items/"+q, url.Values{"action": {"reject_proposal"}, "proposal": {p2}}), http.StatusSeeOther, "Proposal+rejected")
	// The signer edits the level: the proposal is recorded as edited, and the grade is the signer's.
	must(t, signer.post("/staff/items/"+q, url.Values{"proposal": {p1}, "rubric": {"1"}, "grade": {"1"}, "passage": {"p.1 l.3"}, "reason": {"inventory covers all components"}, "confirm": {"1"}}),
		http.StatusSeeOther, "Graded")
	var s1, s2, from string
	var grade int
	w.su.QueryRow(`SELECT state FROM pqr.agent_proposal WHERE id = $1`, p1).Scan(&s1)                                        //nolint:errcheck
	w.su.QueryRow(`SELECT state FROM pqr.agent_proposal WHERE id = $1`, p2).Scan(&s2)                                        //nolint:errcheck
	w.su.QueryRow(`SELECT coalesce(proposal_id::text, ''), grade FROM pqr.grade_queue WHERE id = $1`, q).Scan(&from, &grade) //nolint:errcheck
	if s1 != "edited" || s2 != "rejected" || from != p1 || grade != 1 {
		t.Errorf("proposal %s, other %s, queue from %q grade %d", s1, s2, from, grade)
	}
}

// Disputes through the pages: the supplier opens one, the signer moves it,
// the buyers on the list see the decision and the correction, and the
// supplier downloads the recorded handshake.
func TestDisputePages(t *testing.T) {
	w := newWorld(t)
	sup := w.as(w.person("uSA"))
	must(t, sup.post("/portal/disputes", url.Values{"subject": {"observation"}, "finding": {"f"}, "reason": {"r"}, "endpoint": {"nonsense"}}),
		http.StatusBadRequest, "host:port/protocol")
	r := sup.post("/portal/disputes", url.Values{"subject": {"grade"}, "finding": {"NEW-DISPUTE-FINDING L1 graded E1"},
		"reason": {"The inventory is signed and dated."}})
	must(t, r, http.StatusSeeOther, "/portal/disputes/")
	id := strings.TrimPrefix(strings.SplitN(r.loc, "?", 2)[0], "/portal/disputes/")
	must(t, sup.get("/portal/disputes/"+id), http.StatusOK, "NEW-DISPUTE-FINDING", "acknowledgement due")
	signer := w.as(w.person("signer"))
	must(t, signer.get("/staff/disputes"), http.StatusOK, "NEW-DISPUTE-FINDING", "acknowledge by")
	must(t, signer.post("/staff/disputes/"+id, url.Values{"action": {"close"}}), http.StatusBadRequest, "Not allowed")
	must(t, signer.post("/staff/disputes/"+id, url.Values{"action": {"acknowledge"}}), http.StatusSeeOther)
	must(t, signer.post("/staff/disputes/"+id, url.Values{"action": {"decide"}, "outcome": {"upheld"}, "text": {"NEW-DECISION signed and dated"}}), http.StatusSeeOther)
	must(t, signer.post("/staff/disputes/"+id, url.Values{"action": {"close"}}), http.StatusBadRequest, "corrected before it closes")
	must(t, signer.post("/staff/disputes/"+id, url.Values{"action": {"correct"}, "text": {"NEW-CORRECTION L1 regraded E2"}}), http.StatusSeeOther)
	must(t, signer.post("/staff/disputes/"+id, url.Values{"action": {"close"}}), http.StatusSeeOther)
	var jobs int
	w.su.QueryRow(`SELECT count(*) FROM job WHERE kind IN ('dispute_remeasure', 'dispute_notice') AND key = $1`, id).Scan(&jobs) //nolint:errcheck
	if jobs != 2 {
		t.Errorf("%d follow-up jobs", jobs)
	}
	alpha := w.as(w.person("uAv"))
	must(t, alpha.get("/app/suppliers/"+w.sup[gSA]), http.StatusOK, "NEW-DISPUTE-FINDING", "NEW-DECISION", "NEW-CORRECTION")
	mustNot(t, w.as(w.person("uBo")).get("/app/suppliers/"+w.sup[gSA]), "NEW-DISPUTE-FINDING")
	// The seeded re-measurement's record, for Xmail only.
	xm := w.as(w.person("uSX"))
	must(t, xm.get("/portal/disputes/"+w.ids["dX"]), http.StatusOK, "XMAIL-REMEASURED-SUMMARY", "/records/0")
	must(t, xm.get("/portal/disputes/"+w.ids["dX"]+"/records/0"), http.StatusOK, "XMAIL-RECORD-BYTES")
	must(t, xm.get("/portal/disputes/"+w.ids["dX"]+"/records/1"), http.StatusNotFound)
	must(t, sup.get("/portal/disputes/"+w.ids["dX"]+"/records/0"), http.StatusNotFound)
}

// Method 1.0: a buyer confirms a discovered endpoint's role; the page shows
// the cap until then, and the confirmation is the buyer's own.
func TestConfirmRole(t *testing.T) {
	w := newWorld(t)
	owner := w.as(w.person("uAo"))
	page := owner.get("/app/suppliers/" + w.sup[gSX])
	must(t, page, http.StatusOK, "role unconfirmed: counts at most 0.3", "Confirm the role", "Observed", "Attested")
	must(t, owner.post("/app/endpoints/"+w.ids["eSX"]+"/role", url.Values{"role": {"root"}}), http.StatusBadRequest, "Choose a role")
	must(t, owner.post("/app/endpoints/"+w.ids["eSX"]+"/role", url.Values{"role": {"data"}}), http.StatusSeeOther, "Role+confirmed")
	must(t, owner.get("/app/suppliers/"+w.sup[gSX]), http.StatusOK, "role data, confirmed")
	// Beta's view of the same endpoint is unchanged.
	must(t, w.as(w.person("uBo")).get("/app/suppliers/"+w.sup[gSX]), http.StatusOK, "role unconfirmed")
	var n int
	w.su.QueryRow(`SELECT count(*) FROM pqr.endpoint_role WHERE endpoint_id = $1 AND tenant_id = $2 AND role = 'data'`, w.ids["eSX"], w.tenant[gA]).Scan(&n) //nolint:errcheck
	if n != 1 {
		t.Errorf("%d confirmations", n)
	}
	must(t, w.as(w.person("uAv")).post("/app/endpoints/"+w.ids["eSX"]+"/role", url.Values{"role": {"auth"}}), http.StatusForbidden)
}
