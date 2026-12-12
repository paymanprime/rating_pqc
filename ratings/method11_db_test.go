package ratings

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/probe/dnskey"
	"github.com/paymanprime/rating_pqc/probe/mtc"
	"github.com/paymanprime/rating_pqc/probe/oidcprobe"
	"github.com/paymanprime/rating_pqc/probe/samlmeta"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/tenancy"
)

func obsJSON(t *testing.T, o monitor.Obs) []byte {
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// seed11 gives the supplier what method 1.1 reads: a validated zone signed
// with ECDSA P-256 (neutral), an OpenID provider on its sign-in host with an
// RSA-1024 key (a penalty), a SAML provider Alpha declared (RSA-2048), and a
// weekly MTC detection that found an MTC on the api host.
func seed11(t *testing.T, su *sql.DB) {
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	zone := monitor.Obs{Class: "dnssec|ECDSA P-256", Facts: map[string]any{"dnskey": dnskey.Result{Zone: "payroll-co.com", Validated: true,
		Keys: []dnskey.Key{{Flags: 257, Algorithm: 13, Public: make([]byte, 64)}, {Flags: 256, Algorithm: 13, Public: make([]byte, 64)}}}}}
	oidc := monitor.Obs{Class: "oidc|rsa 1024", Facts: map[string]any{"oidc": oidcprobe.Result{Issuer: "https://login.payroll-co.com",
		Keys: []oidcprobe.Key{{Kid: "k", Kty: "RSA", Alg: "RS256", ProfAlg: "rsa", Bits: 1024}}}}}
	saml := monitor.Obs{Class: "saml|rsa 2048", Facts: map[string]any{"saml": samlmeta.Result{EntityID: "https://idp.payroll-co.com",
		Keys: []samlmeta.Key{{Key: score.Key{Alg: "rsa", Bits: 2048}}}}}}
	found := monitor.Obs{Summary: "serves an MTC", Facts: map[string]any{"mtc": mtc.Result{Asked: true, Available: []string{"32473.100.1.8.42"},
		MTCCA: "32473.100", Requested: "32473.100.1.8.42", Leaf: &mtc.Leaf{MTC: true, SigAlg: "1.3.6.1.5.5.7.6.67", LogNumber: 8, Index: 42}}}}
	x(`INSERT INTO pqr.target (host, port, protocol) VALUES ('payroll-co.com', 0, 'dnssec'), ('login.payroll-co.com', 443, 'oidc')`)
	x(`INSERT INTO pqr.target (host, port, protocol, path) VALUES ('idp.payroll-co.com', 443, 'saml', '/saml/metadata')`)
	x(`INSERT INTO pqr.idp (supplier_id, tenant_id, kind, url, source) VALUES ($1, $2, 'saml', 'https://idp.payroll-co.com/saml/metadata', 'buyer')`, sup, tA)
	for key, o := range map[[2]string]monitor.Obs{{"payroll-co.com", "dnssec"}: zone, {"login.payroll-co.com", "oidc"}: oidc, {"idp.payroll-co.com", "saml"}: saml} {
		x(`INSERT INTO pqr.observation_state (target_id, class, majority, observed_at, confirmed_at)
			SELECT id, $3, $4, now() - interval '1 day', now() FROM pqr.target WHERE host = $1 AND protocol = $2`, key[0], key[1], o.Class, obsJSON(t, o))
	}
	x(`INSERT INTO pqr.observation (target_id, region, probe, at, outcome, detail)
		SELECT id, 'us-east-1', 'MTC', now() - interval '3 days', 'ok', $1 FROM pqr.target WHERE host = 'api.payroll-co.com' AND protocol = 'tls'`, obsJSON(t, found))
}

func findingCodes(r score.Rating) map[string]string {
	out := map[string]string{}
	for _, f := range r.Findings {
		out[f.Code+" "+f.Ref] = f.Detail
	}
	return out
}

// TestMethod11Snapshot: what the snapshot carries for each buyer, and how
// 1.0 and 1.1 score it (Stage 5 plan, "Method 1.1").
func TestMethod11Snapshot(t *testing.T) {
	su, _, d, _ := setup(t)
	seed11(t, su)
	now := d.now().Truncate(time.Microsecond)
	build := func(tenant string) *Input {
		var in *Input
		err := tenancy.Tx(context.Background(), d.DB, tenancy.ForTenant(tenant), func(tx *sql.Tx) error {
			var err error
			in, err = Build(context.Background(), tx, d.bank(), tenant, sup, now)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return in
	}
	a := build(tA)
	ids := map[string]score.Asset{}
	for _, x := range a.Snapshot.Assets {
		ids[x.ID] = x
	}
	if len(a.Snapshot.Assets) != 3 || ids["dnssec:payroll-co.com"].Kind != score.AssetDNSSEC ||
		ids["oidc:login.payroll-co.com"].Keys[0].Bits != 1024 || ids["oidc:login.payroll-co.com"].Declared ||
		!ids["saml:idp.payroll-co.com/saml/metadata"].Declared {
		t.Fatalf("Alpha's assets: %+v", a.Snapshot.Assets)
	}
	// Beta did not declare the SAML provider, and sees no other: two assets.
	if b := build(tB); len(b.Snapshot.Assets) != 2 {
		t.Errorf("Beta's assets: %+v", b.Snapshot.Assets)
	}
	var api *score.Endpoint
	for i := range a.Snapshot.Endpoints {
		if a.Snapshot.Endpoints[i].ID == EndpointID("api.payroll-co.com", 443, "tls") {
			api = &a.Snapshot.Endpoints[i]
		}
	}
	if api == nil || api.MTC == nil || api.MTC.LogNumber != 8 {
		t.Fatalf("api endpoint's MTC: %+v", api)
	}
	r10, err := score.Score(a.Snapshot, a.Profile, score.Method10())
	if err != nil {
		t.Fatal(err)
	}
	r11, err := score.Score(a.Snapshot, a.Profile, score.Method11())
	if err != nil {
		t.Fatal(err)
	}
	f10, f11 := findingCodes(r10), findingCodes(r11)
	if _, ok := f10["ASSETSUNSCORED "]; !ok {
		t.Errorf("1.0 findings %v", f10)
	}
	for _, k := range []string{"DNSSECNEUTRAL dnssec:payroll-co.com", "MTCAVAILABLE api.payroll-co.com:443/tls", "ROLE oidc:login.payroll-co.com"} {
		if _, ok := f11[k]; !ok {
			t.Errorf("1.1: no %s in %v", k, f11)
		}
	}
	without := a.Snapshot
	without.Assets = nil
	for _, x := range a.Snapshot.Assets {
		if x.ID != "oidc:login.payroll-co.com" {
			without.Assets = append(without.Assets, x)
		}
	}
	rw, _ := score.Score(without, a.Profile, score.Method11())
	if r11.S[2] >= rw.S[2] {
		t.Errorf("an RSA-1024 token key should lower S2 under 1.1: %.4f >= %.4f", r11.S[2], rw.S[2])
	}
	t.Logf("Alpha: 1.0 %.2f (S2 %.4f); 1.1 %.2f (S2 %.4f), band %s", r10.Score, r10.S[2], r11.Score, r11.S[2], r11.Band)
}

// TestMethodSchedule: before the notice, the tenant's method; during it, 1.1
// beside it in rating_preview; from the date in force, 1.1 itself.
func TestMethodSchedule(t *testing.T) {
	su, _, d, _ := setup(t)
	seed11(t, su)
	if _, err := su.Exec(`INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) VALUES ($1, 'method10', true, 't')`, tA); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	previews := func() int {
		var n int
		if err := su.QueryRow(`SELECT count(*) FROM pqr.rating_preview WHERE tenant_id = $1 AND method = '1.1.0'`, tA).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	d.Dates = &Schedule{Notice: now.Add(24 * time.Hour), From: now.Add(30 * 24 * time.Hour)}
	if r := rate(t, d, tA); r.Rating.Method != "1.0.0" || previews() != 0 {
		t.Fatalf("before the notice: %s, %d previews", r.Rating.Method, previews())
	}
	d.Dates = &Schedule{Notice: now.Add(-24 * time.Hour), From: now.Add(29 * 24 * time.Hour)}
	r := rate(t, d, tA)
	if r.Rating.Method != "1.0.0" || previews() != 1 {
		t.Fatalf("during the notice: %s, %d previews", r.Rating.Method, previews())
	}
	var bits, snap string
	var from time.Time
	if err := su.QueryRow(`SELECT bits, snapshot, in_force_from FROM pqr.rating_preview WHERE tenant_id = $1`, tA).Scan(&bits, &snap, &from); err != nil {
		t.Fatal(err)
	}
	if snap != r.Rating.Snapshot || from.Sub(d.Dates.From).Abs() > time.Millisecond {
		t.Errorf("preview names snapshot %s (rating's %s), in force %v", snap, r.Rating.Snapshot, from)
	}
	// The preview recomputes from the rating's own snapshot under 1.1.
	var body []byte
	if err := su.QueryRow(`SELECT body FROM pqr.rating_snapshot WHERE id = $1`, snap).Scan(&body); err != nil {
		t.Fatal(err)
	}
	var s score.Snapshot
	_ = json.Unmarshal(body, &s)
	p, _ := score.LookupProfile(score.DefaultProfile)
	again, _ := score.Score(s, p, score.Method11())
	if Bits(again) != bits {
		t.Errorf("preview bits %s, recomputed %s", bits, Bits(again))
	}
	d.Dates = &Schedule{Notice: now.Add(-31 * 24 * time.Hour), From: now.Add(-time.Hour)}
	if r := rate(t, d, tA); r.Rating.Method != "1.1.0" {
		t.Fatalf("in force: %s", r.Rating.Method)
	}
	// Every stored rating still recomputes under its own method (X-01).
	rs, err := su.Query(`SELECT id::text, method FROM pqr.rating WHERE tenant_id = $1`, tA)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	n := 0
	for rs.Next() {
		var id, method string
		_ = rs.Scan(&id, &method)
		stored, again, err := Recompute(context.Background(), su, id)
		if err != nil || stored != again {
			t.Errorf("rating %s (%s): %v; %s vs %s", id, method, err, stored, again)
		}
		n++
	}
	if n != 3 {
		t.Errorf("%d ratings", n)
	}
}

func TestReadSchedule(t *testing.T) {
	su, _, _, _ := setup(t)
	s, err := ReadSchedule(context.Background(), su)
	if err != nil || !s.Notice.IsZero() || !s.From.IsZero() {
		t.Fatalf("unset: %+v %v", s, err)
	}
	if _, err := su.Exec(`UPDATE flag SET value = '"2027-06-01T04:00:00Z"' WHERE name = 'method11_notice';
		UPDATE flag SET value = '"2027-07-01T04:00:00Z"' WHERE name = 'method11_from'`); err != nil {
		t.Fatal(err)
	}
	s, err = ReadSchedule(context.Background(), su)
	if err != nil || !s.Previewing(time.Date(2027, 6, 15, 0, 0, 0, 0, time.UTC)) || s.Previewing(time.Date(2027, 7, 1, 4, 0, 0, 0, time.UTC)) ||
		!s.InForce(time.Date(2027, 7, 1, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := su.Exec(`UPDATE flag SET value = '"2027-08-01T04:00:00Z"' WHERE name = 'method11_notice'`); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSchedule(context.Background(), su); err == nil {
		t.Error("a notice after the date in force was accepted")
	}
}

// TestMethodNotices: the buyer's list goes to its owners and analysts; the
// letter goes to the contact the buyer wrote to, and only where it wrote.
func TestMethodNotices(t *testing.T) {
	su, _, d, m := setup(t)
	if _, err := su.Exec(`INSERT INTO pqr.campaign (tenant_id, supplier_id, tier, from_name, contact_email, send_at, due_at, created_by, sent_at)
		VALUES ($1, $2, 1, 'Alpha Bank', 'it@payroll-co.com', now(), now() + interval '30 days', gen_random_uuid(), now())`, tA, sup); err != nil {
		t.Fatal(err)
	}
	from := time.Date(2027, 7, 1, 4, 0, 0, 0, time.UTC)
	item := NoticeItem{Supplier: sup, Name: "Payroll", FromScore: 41.2, FromBand: "D", ToScore: 39.9, ToBand: "E",
		Findings: []score.Finding{{Code: "DNSSECNEUTRAL", Ref: "dnssec:payroll-co.com"}, {Code: "ROLE", Ref: "oidc:login.payroll-co.com"}}}
	n, err := QueueNotices(context.Background(), su, "1.1.0", from, map[string][]NoticeItem{tA: {item}, tB: {item}})
	if err != nil || n != 4 {
		t.Fatalf("%d jobs, %v", n, err)
	}
	if n, _ := QueueNotices(context.Background(), su, "1.1.0", from, map[string][]NoticeItem{tA: {item}}); n != 0 {
		t.Fatalf("a second run queued %d", n)
	}
	runJobs(t, d)
	if len(m.sent["owner@alpha.example"]) != 1 || len(m.sent["analyst@alpha.example"]) != 1 || len(m.sent["viewer@alpha.example"]) != 0 {
		t.Errorf("buyer notices: %v", m.sent)
	}
	e := m.sent["owner@alpha.example"][0]
	if !strings.Contains(e.Text, "Payroll: 41.2 (band D) becomes 39.9 (band E)") || !strings.Contains(e.Text, "DNSSECNEUTRAL") {
		t.Errorf("notice:\n%s", e.Text)
	}
	l := m.sent["it@payroll-co.com"]
	if len(l) != 1 || !strings.Contains(l[0].Text, "Alpha Bank rates") || !strings.Contains(l[0].Text, "/portal/disputes") {
		t.Fatalf("letters: %+v", l) // one: Beta never wrote to the supplier
	}
	if strings.Contains(l[0].Text, "Beta") {
		t.Error("the letter names a buyer that has not written to the supplier")
	}
}
