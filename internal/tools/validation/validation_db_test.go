package validation

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/monitor/sched"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

const tenantA = "00000000-0000-4000-8000-00000000000a"

func obsJSON(group string) []byte {
	o := monitor.Obs{Class: "tls|" + group, Summary: group, KEX: &score.KEX{Protocol: "tls", Group: group},
		Chain: []score.Key{{Alg: "ecdsa", Param: "P-256"}, {Alg: "ecdsa", Param: "P-384", CA: true}}}
	b, _ := json.Marshal(o)
	return b
}

func seed(t *testing.T) (*sql.DB, *sql.DB) {
	t.Helper()
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	x(`INSERT INTO pqr.tenant (id, name, horizon_z) VALUES ($1, 'Alpha', 10), ('00000000-0000-4000-8000-00000000000b', 'Beta', 10)`, tenantA)
	x(`INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) VALUES ($1, 'monitoring', true, 't'), ($1, 'ratings', true, 't')`, tenantA)
	// Twelve suppliers on Alpha's list, four endpoints each: two own, one alias, one shared.
	for i := 1; i <= 12; i++ {
		sup := fmt.Sprintf("00000000-0000-4000-8000-0000000001%02d", i)
		dom := fmt.Sprintf("supplier%02d.com", i)
		x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, $2, $3)`, sup, fmt.Sprintf("Supplier %02d", i), dom)
		x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ($1, $2, 1)`, tenantA, sup)
		for k, e := range []struct{ host, attr string }{{"api." + dom, "own"}, {"login." + dom, "own"}, {"files." + dom, "alias"}, {"cdn-" + dom, "shared"}} {
			ev, _ := json.Marshal(evidence.Evidence{Host: e.host, Domain: dom, Source: "ct", CNAMEs: []string{"edge.example-cdn.net."},
				CertNames: []string{e.host, "www." + dom}, Reasons: "secret"})
			x(`INSERT INTO pqr.endpoint (supplier_id, host, port, protocol, role, source, attribution, evidence)
				VALUES ($1, $2, 443, 'tls', $3, 'discovered', $4, $5)`, sup, e.host, []string{"data", "auth", "data", "portal"}[k], e.attr, ev)
		}
	}
	// A supplier on Beta's list only never appears in Alpha's sample.
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ('00000000-0000-4000-8000-0000000002ff', 'Beta only', 'betaonly.com')`)
	x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ('00000000-0000-4000-8000-00000000000b', '00000000-0000-4000-8000-0000000002ff', 1)`)
	x(`INSERT INTO pqr.endpoint (supplier_id, host, port, protocol, source, attribution) VALUES ('00000000-0000-4000-8000-0000000002ff', 'api.betaonly.com', 443, 'tls', 'discovered', 'own')`)
	x(`INSERT INTO pqr.target (host, port, protocol, last_wanted) SELECT DISTINCT host, port, protocol, now() FROM pqr.endpoint`)
	x(`INSERT INTO pqr.observation_state (target_id, class, majority, observed_at, confirmed_at)
		SELECT id, 'tls|X25519MLKEM768', $1, now() - interval '1 hour', now() - interval '30 days' FROM pqr.target`, obsJSON("X25519MLKEM768"))
	// Supplier 12's login changed class two days ago: not quiet, so not
	// chosen. Supplier 11's api was first seen two days ago: not a change.
	x(`UPDATE pqr.observation_state SET confirmed_at = now() - interval '2 days' WHERE target_id IN
		(SELECT id FROM pqr.target WHERE host IN ('login.supplier12.com', 'api.supplier11.com'))`)
	x(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome, class, detail)
		SELECT id, 'us-east-1', 'P1a', now() - interval '3 days', 'ok', 'tls|X25519', $1 FROM pqr.target WHERE host = 'login.supplier12.com'`,
		obsJSON("X25519"))
	x(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome, class, detail)
		SELECT id, 'us-east-1', 'P1a', now() - interval '2 days', 'ok', 'tls|X25519MLKEM768', $1 FROM pqr.target WHERE host = 'api.supplier11.com'`,
		obsJSON("X25519MLKEM768"))
	return su, app
}

func TestV2EndToEnd(t *testing.T) {
	_, app := seed(t)
	ctx := context.Background()
	s, err := DrawV2(ctx, app, "jan", "seed-1", []string{tenantA}, map[string]int{"own": 20, "alias": 10, "shared": 20}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, it := range s.Items {
		n[it.Class]++
		if strings.Contains(it.Host, "betaonly") {
			t.Fatal("drew another buyer's supplier")
		}
	}
	if n["own"] != 20 || n["alias"] != 10 || n["shared"] != 12 {
		t.Fatalf("drew %v", n)
	}
	if short := s.Short(); len(short) != 1 || !strings.HasPrefix(short[0], "low confidence: 12 of 20") {
		t.Errorf("short %v", short)
	}
	again, _ := DrawV2(ctx, app, "jan", "seed-1", []string{tenantA}, map[string]int{"own": 20, "alias": 10, "shared": 20}, time.Now())
	for i := range s.Items {
		if s.Items[i].Endpoint != again.Items[i].Endpoint || s.Items[i].ID != fmt.Sprintf("A%03d", i+1) {
			t.Fatal("the draw is not repeatable")
		}
	}
	// The sheet shows the evidence, not the class or the classifier's reason.
	page, err := SheetHTML(s, "C")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"A001", "edge.example-cdn.net.", "www.supplier", "Download labels"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("sheet lacks %q", want)
		}
	}
	if strings.Contains(string(page), "secret") || strings.Contains(string(page), `"alias"`) {
		t.Error("the sheet shows the class or reason")
	}
	if c := SheetCSV(s, "M"); strings.Count(string(c), "\n") != len(s.Items)+1 {
		t.Error("csv sheet rows")
	}

	// C says every endpoint is the supplier's except two shared ones; M
	// disagrees on one own endpoint, settled as the supplier's.
	var ca, mb, ag strings.Builder
	ca.WriteString("id,label,note\n")
	mb.WriteString("label,id\n") // columns in any order
	ag.WriteString("id,label,note\n")
	sharedNo := 0
	for _, it := range s.Items {
		label := "yes"
		if it.Class == "shared" && sharedNo < 2 {
			label, sharedNo = "no", sharedNo+1
		}
		fmt.Fprintf(&ca, "%s,%s,\n", it.ID, label)
		if it.ID == firstOf(s, "own") {
			fmt.Fprintf(&mb, "no,%s\n", it.ID)
			fmt.Fprintf(&ag, "%s,yes,\"Settled 27 Jan: the alias is the supplier's own tenant on the CDN\"\n", it.ID)
			continue
		}
		fmt.Fprintf(&mb, "%s,%s\n", label, it.ID)
	}
	la, err := ReadLabels(strings.NewReader(ca.String()), s, false)
	if err != nil {
		t.Fatal(err)
	}
	lb, err := ReadLabels(strings.NewReader(mb.String()), s, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLabels(strings.NewReader("id,label\nA001,maybe\n"), s, false); err == nil {
		t.Error("accepted a label other than yes or no")
	}
	if _, err := ReadLabels(strings.NewReader("id,label\nA001,yes\n"), s, false); err == nil || !strings.Contains(err.Error(), "not labelled") {
		t.Errorf("accepted an incomplete sheet: %v", err)
	}
	rep := ScoreV2(s, la, lb, nil)
	if rep.Pass || len(rep.Unresolved) != 1 || !strings.Contains(rep.Markdown(s), "not yet settled") {
		t.Fatalf("unsettled: %+v", rep)
	}
	lg, err := ReadLabels(strings.NewReader(ag.String()), s, true)
	if err != nil {
		t.Fatal(err)
	}
	rep = ScoreV2(s, la, lb, lg)
	if len(rep.Unresolved) != 0 || rep.Classes[0].Correct != 20 || rep.Classes[2].Correct != 10 || rep.Classes[2].N != 12 {
		t.Fatalf("%+v", rep.Classes)
	}
	// 20 of 20 is too few to pass: the lower bound is 83.9%.
	if rep.Pass || rep.Classes[0].Attrib != 0.838 {
		t.Errorf("pass %v a_e %.3f", rep.Pass, rep.Classes[0].Attrib)
	}
	md := rep.Markdown(s)
	for _, want := range []string{"Cohen's kappa", "| high | own | 20 of 20 |", "Settled 27 Jan", "Fail"} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q:\n%s", want, md)
		}
	}
}

func firstOf(s *V2Sample, class string) string {
	for _, it := range s.Items {
		if it.Class == class {
			return it.ID
		}
	}
	return ""
}

func TestV4EndToEnd(t *testing.T) {
	su, app := seed(t)
	ctx := context.Background()
	now := time.Now().UTC()
	start := now.Truncate(time.Hour).Add(24 * time.Hour)
	dry, err := SetupV4(ctx, app, evidence.Default(), "jan", "s", tenantA, start, 1000, 60, true, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(dry.Suppliers) != 11 || dry.Jobs != 0 {
		t.Fatalf("every quiet supplier: %d, jobs %d; want 11 and none", len(dry.Suppliers), dry.Jobs)
	}
	set, err := SetupV4(ctx, app, evidence.Default(), "jan", "s", tenantA, start, 30, 60, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Suppliers) != 8 || set.Endpoints != 32 {
		t.Fatalf("%d suppliers, %d endpoints", len(set.Suppliers), set.Endpoints)
	}
	for _, s := range set.Suppliers {
		if s.ID == "00000000-0000-4000-8000-000000000112" {
			t.Fatal("chose a supplier whose endpoint changed last week")
		}
		if len(s.Snapshot.Endpoints) != 4 || !s.Snapshot.AsOf.Equal(start) {
			t.Fatalf("snapshot %d endpoints as of %v", len(s.Snapshot.Endpoints), s.Snapshot.AsOf)
		}
	}
	if set.Jobs != 32*monitor.V4Rounds*5 {
		t.Errorf("%d jobs", set.Jobs)
	}
	// The run: every region sees the hybrid in every round, except that the
	// first supplier's api endpoint is classical in two regions in rounds 5
	// to 8, and nobody reports for one target in round 21.
	flip := set.Suppliers[0].Targets[fmt.Sprintf("api.supplier%s.com:443/tls", strings.TrimPrefix(set.Suppliers[0].Name, "Supplier "))]
	silent := set.Suppliers[1].Targets[fmt.Sprintf("login.supplier%s.com:443/tls", strings.TrimPrefix(set.Suppliers[1].Name, "Supplier "))]
	if flip == 0 || silent == 0 {
		t.Fatalf("targets %v", set.Suppliers[0].Targets)
	}
	_, err = su.Exec(`INSERT INTO pqr.observation (target_id, job_id, region, probe, at, outcome, class, detail)
		SELECT j.target_id, j.id, j.region, j.probe, j.at, 'ok', CASE WHEN j.target_id = $1 AND j.v4_round BETWEEN 5 AND 8 AND j.region <> $3
		  THEN 'tls|X25519' ELSE 'tls|X25519MLKEM768' END,
		  CASE WHEN j.target_id = $1 AND j.v4_round BETWEEN 5 AND 8 AND j.region <> $3 THEN $4::jsonb ELSE $5::jsonb END
		FROM pqr.mon_job j WHERE j.v4_round > 0 AND j.probe = 'P1a' AND NOT (j.target_id = $2 AND j.v4_round = 21)`,
		flip, silent, sched.Regions[0], obsJSON("X25519"), obsJSON("X25519MLKEM768"))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := AnalyseV4(ctx, app, set, score.Method09(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Rows) != 8 || len(rep.Rows[0].Scores) != monitor.V4Rounds || rep.Missing != 1 || rep.TargetRound != 32*monitor.V4Rounds {
		t.Fatalf("%d rows, missing %d of %d", len(rep.Rows), rep.Missing, rep.TargetRound)
	}
	top := rep.Rows[0]
	if top.Supplier != set.Suppliers[0].ID || top.Span < V4MaxSpan || len(top.Flips) != 1 || !strings.Contains(top.Flips[0], "tls|X25519 ×4") {
		t.Fatalf("most unstable: %+v", top)
	}
	for _, r := range rep.Rows[1:] {
		if r.Span != 0 {
			t.Errorf("%s spans %.3f with nothing changed", r.Name, r.Span)
		}
	}
	if rep.Pass || len(rep.Unexplained) != 1 || rep.Stable != 7 {
		t.Fatalf("pass %v unexplained %v stable %d", rep.Pass, rep.Unexplained, rep.Stable)
	}
	t.Logf("ICC %.4f, span %.2f", rep.ICC, top.Span)
	rep, err = AnalyseV4(ctx, app, set, score.Method09(), map[string]string{top.Supplier: "api pool mixes old and new load balancers"})
	if err != nil {
		t.Fatal(err)
	}
	md := rep.Markdown(set)
	if len(rep.Unexplained) != 0 || !strings.Contains(md, "old and new load balancers") {
		t.Errorf("explanation not applied:\n%s", md)
	}
	// 7 of 8 is 87.5%, short of 95%: still a fail, whatever the ICC.
	if rep.Pass || !strings.Contains(md, "Fail") {
		t.Errorf("pass with 7 of 8 stable:\n%s", md)
	}
}
