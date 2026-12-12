package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/auditlog"
	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/internal/jobq"
)

// U-04, end to end on the test tenant: import, campaign, reminder-free
// send, the supplier's sign-in, answers, uploads, conversion, release and
// the buyers' views. Alpha is granted the answers and one upload; Beta,
// which asked too, is granted nothing; the buyer sees exactly what was
// granted, and loses it on revocation.

func (c *client) importCSV(t *testing.T, csv string) resp {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("csrf", c.csrf)
	fw, _ := mw.CreateFormFile("file", "suppliers.csv")
	_, _ = fw.Write([]byte(csv))
	_ = mw.Close()
	r := httptest.NewRequest(http.MethodPost, baseURL+"/app/suppliers/import", &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	for _, ck := range c.cookies {
		r.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	c.w.h.ServeHTTP(rec, r)
	return resp{code: rec.Code, body: rec.Body.String(), loc: rec.Header().Get("Location")}
}

func (w *world) person(name string) principal {
	for _, p := range w.people {
		if p.name == name {
			return p
		}
	}
	w.t.Fatalf("no principal %s", name)
	return principal{}
}

func (w *world) work(t *testing.T, now time.Time) int {
	t.Helper()
	d := &evidence.Deps{DB: w.app, Mail: w.mail, TokenKey: w.s.Cfg.TokenKey, BaseURL: baseURL, Now: func() time.Time { return now }}
	q := &jobq.Queue{DB: w.app, Worker: "e2e"}
	d.Register(q)
	ctx := context.Background()
	if err := d.ScheduleCampaigns(ctx); err != nil {
		t.Fatal(err)
	}
	n := 0
	for {
		ran, err := q.RunOne(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !ran {
			return n
		}
		n++
	}
}

func must(t *testing.T, r resp, code int, contains ...string) {
	t.Helper()
	if r.code != code {
		t.Fatalf("got %d %s, want %d\n%s", r.code, r.loc, code, r.body)
	}
	for _, s := range contains {
		if !strings.Contains(r.body+r.loc, s) {
			t.Fatalf("response lacks %q\n%s", s, r.body)
		}
	}
}

func mustNot(t *testing.T, r resp, absent ...string) {
	t.Helper()
	for _, s := range absent {
		if strings.Contains(r.body+r.loc, s) {
			t.Fatalf("response shows %q\n%s", s, r.body)
		}
	}
}

var linkRE = regexp.MustCompile(`http://pqr\.test(/[A-Za-z0-9/_.\-]+)`)

func TestEndToEnd(t *testing.T) {
	w := newWorld(t)
	alphaOwner, alphaAnalyst, alphaViewer := w.as(w.person("uAo")), w.as(w.person("uAa")), w.as(w.person("uAv"))
	betaOwner := w.as(w.person("uBo"))

	// 1. Both buyers import the same new supplier; Alpha also declares an endpoint.
	must(t, alphaAnalyst.importCSV(t, "name,domain,tier,endpoints,service\nNewco Ltd,newco-pqr-test.com,1,files.newco-pqr-test.com:22/ssh,software\nBad line,,9,,\n"),
		http.StatusOK, "1 suppliers imported", "Lines not imported")
	must(t, betaOwner.importCSV(t, "name,domain,tier,endpoints,service\nNewco,https://www.newco-pqr-test.com/,2,,software\n"), http.StatusOK, "1 suppliers imported")
	var newco string
	if err := w.su.QueryRow(`SELECT id::text FROM pqr.supplier WHERE domain = 'newco-pqr-test.com'`).Scan(&newco); err != nil {
		t.Fatal(err)
	}
	must(t, alphaViewer.get("/app/suppliers/"+newco), http.StatusOK, "Newco Ltd", "files.newco-pqr-test.com:22/ssh")
	mustNot(t, betaOwner.get("/app/suppliers/"+newco), "files.newco-pqr-test.com")
	must(t, alphaViewer.post("/app/suppliers/"+newco, url.Values{"tier": {"1"}}), http.StatusForbidden)

	// 2. Campaigns: Alpha's tier 1 (all items), Beta's tier 2 (twelve).
	day := time.Now().UTC().AddDate(0, 0, 2).Format("2006-01-02")
	must(t, alphaAnalyst.post("/app/campaigns", url.Values{"supplier": {newco}, "email": {"Sec@Newco-PQR-Test.com"}, "zone": {"Europe/London"}, "date": {day}}),
		http.StatusSeeOther, "Scheduled")
	must(t, betaOwner.post("/app/campaigns", url.Values{"supplier": {newco}, "email": {"sec@newco-pqr-test.com"}, "zone": {"America/New_York"}, "date": {day}}),
		http.StatusSeeOther)
	var items map[string]int = map[string]int{}
	rs, err := w.su.Query(`SELECT t.name, count(*) FROM pqr.campaign_item i JOIN pqr.tenant t ON t.id = i.tenant_id WHERE i.supplier_id = $1 GROUP BY t.name`, newco)
	if err != nil {
		t.Fatal(err)
	}
	for rs.Next() {
		var n string
		var k int
		_ = rs.Scan(&n, &k)
		items[n] = k
	}
	rs.Close()
	if items["Alpha Bank"] != 30 || items["Beta Insurer"] != 12 {
		t.Fatalf("campaign items %v, want 30 and 12", items)
	}

	// 3. Nothing goes before 09:00 local; then each buyer's mail goes once.
	sendDay, _ := time.Parse("2006-01-02", day)
	w.work(t, sendDay.Add(7*time.Hour)) // 07:00 UTC is 07:00 in London
	for _, m := range w.mail.sent {
		if m.To == "sec@newco-pqr-test.com" {
			t.Fatal("a campaign mail went before 09:00 in the recipient's time zone")
		}
	}
	w.work(t, sendDay.Add(15*time.Hour)) // 09:00 in London and 10:00 in New York have both passed
	w.work(t, sendDay.Add(15*time.Hour+time.Minute))
	var toNewco []sentMail
	for _, m := range w.mail.sent {
		if m.To == "sec@newco-pqr-test.com" {
			toNewco = append(toNewco, m)
		}
	}
	if len(toNewco) != 2 {
		rs, _ := w.su.Query(`SELECT kind, key, state, coalesce(last_error, '') FROM job ORDER BY id`)
		for rs.Next() {
			var k, key, st, e string
			_ = rs.Scan(&k, &key, &st, &e)
			t.Log(k, key, st, e)
		}
		rs.Close()
		t.Fatalf("%d campaign mails, want 2", len(toNewco))
	}
	var alphaLink string
	for _, m := range toNewco {
		if strings.Contains(m.E.Text, "Alpha Bank") {
			alphaLink = linkRE.FindStringSubmatch(m.E.Text)[1]
			if strings.Contains(m.E.Text, "Beta") {
				t.Fatal("Alpha's mail names Beta")
			}
		}
	}
	if alphaLink == "" {
		t.Fatal("no mail from Alpha")
	}

	// 4. The supplier follows the link; the sign-in link goes to the campaign's
	// address, never to whoever holds the campaign link.
	sup := w.as(principal{name: "newco"})
	must(t, sup.get(alphaLink), http.StatusOK, "Alpha Bank asks Newco", "sec@newco-pqr-test.com")
	must(t, sup.post(alphaLink, url.Values{"email": {"attacker@evil.example"}}), http.StatusOK, "sec@newco-pqr-test.com")
	signin := linkRE.FindStringSubmatch(w.mail.last(t, "sec@newco-pqr-test.com").E.Text)[1]
	if !strings.HasPrefix(signin, "/app/signin/") {
		t.Fatalf("sign-in link %s", signin)
	}
	thief := w.as(principal{name: "thief"})
	must(t, thief.post(signin, url.Values{}), http.StatusBadRequest, "different browser") // bound to the browser that asked
	must(t, sup.get(signin), http.StatusOK, "Sign in")
	must(t, sup.post(signin, url.Values{}), http.StatusSeeOther, "/portal/")
	must(t, sup.post(signin, url.Values{}), http.StatusBadRequest) // used once only
	sup.signedIn()
	home := sup.get("/portal/")
	must(t, home, http.StatusOK, "Alpha Bank", "Beta Insurer", "L1")

	// 5. Answers: L1 with a date and signer; T3 corrects what monitoring observed.
	must(t, sup.post("/portal/questions/L1", url.Values{"body": {"NEWCO-L1: inventory of all keys, owner CISO"}, "dated": {"2026-10-01"}, "signed_by": {"Jo Smith, CISO"}}),
		http.StatusSeeOther)
	must(t, sup.post("/portal/questions/T3", url.Values{"body": {"NEWCO-T3: we use hybrid key exchange"}, "prefill": {"correct"}}), http.StatusSeeOther)
	must(t, sup.get("/portal/questions/ZZ1"), http.StatusNotFound)

	// 6. Two uploads: the browser posts to the bucket, which sends it back.
	upload := func(name string) string {
		r := sup.post("/portal/uploads", url.Values{"filename": {name}, "type": {"application/pdf"}})
		must(t, r, http.StatusOK, "https://quarantine.test/")
		if csp := r.hdr.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://quarantine.test") {
			t.Fatalf("upload page CSP %q", csp)
		}
		m := regexp.MustCompile(`name="key" value="(uploads/[0-9a-f-]+/([0-9a-f-]+))"`).FindStringSubmatch(r.body)
		if m == nil {
			t.Fatal("no key field")
		}
		must(t, sup.get("/portal/uploads/"+m[2]+"/done?key="+url.QueryEscape("uploads/"+w.ids["sX"]+"/"+m[2])), http.StatusNotFound) // wrong key
		must(t, sup.get("/portal/uploads/"+m[2]+"/done?key="+url.QueryEscape(m[1])), http.StatusSeeOther, "being+converted")
		args, _ := json.Marshal(evidence.Converted{Artefact: m[2], State: "converted", SHA256: "ab", Size: 1000, Type: "application/pdf", Pages: 2})
		if _, err := jobq.Insert(context.Background(), w.app, evidence.KindConverted, m[2], json.RawMessage(args), time.Time{}); err != nil {
			t.Fatal(err)
		}
		w.work(t, time.Now())
		return m[2]
	}
	roadmap, secret := upload("newco-roadmap.pdf"), upload("newco-secret.pdf")
	must(t, sup.get("/portal/uploads"), http.StatusOK, "newco-roadmap.pdf", "2 pages")

	// 7. Submit: answers and the roadmap to Alpha only.
	review := sup.get("/portal/submit")
	must(t, review, http.StatusOK, "Alpha Bank", "Beta Insurer", "L1", "T3")
	TA, TB := w.tenant[gA], w.tenant[gB]
	must(t, sup.post("/portal/submit", url.Values{"answers_to": {TA}, "artefact_to": {TA + ":" + roadmap}}), http.StatusSeeOther, "Submitted+2+answers")
	must(t, sup.post("/portal/submit", url.Values{"answers_to": {w.ids["tA"][:8] + "-0000-4000-8000-000000000000"}}), http.StatusBadRequest)

	// 8. Alpha sees exactly what was granted; Beta sees none of it.
	file := alphaViewer.get("/app/suppliers/" + newco)
	must(t, file, http.StatusOK, "NEWCO-L1", "NEWCO-T3", "newco-roadmap.pdf", "contradicts an observation")
	mustNot(t, file, "newco-secret.pdf", secret)
	must(t, alphaViewer.get("/app/artefacts/"+roadmap+"/pages/1"), http.StatusOK, "PAGE pages/"+roadmap)
	must(t, alphaViewer.get("/app/artefacts/"+roadmap+"/pages/3"), http.StatusNotFound)
	must(t, alphaViewer.get("/app/artefacts/"+secret+"/pages/1"), http.StatusNotFound)
	bfile := betaOwner.get("/app/suppliers/" + newco)
	must(t, bfile, http.StatusOK, "has not released answers to you")
	mustNot(t, bfile, "NEWCO-L1", "NEWCO-T3", "newco-roadmap.pdf", "files.newco-pqr-test.com")
	must(t, betaOwner.get("/app/artefacts/"+roadmap+"/pages/1"), http.StatusNotFound)

	// 9. The signer sees the two answers, the roadmap's pages and the
	// contradiction, and nothing of either buyer.
	signer := w.as(w.person("signer"))
	queue := signer.get("/staff/")
	must(t, queue, http.StatusOK, "L1", "T3", newco[:8])
	mustNot(t, queue, "Alpha", "Beta", TA, TB)
	must(t, signer.get("/staff/contradictions"), http.StatusOK, "we use hybrid key exchange")

	// 10. Revocation takes effect at once.
	grants := sup.get("/portal/grants")
	m := regexp.MustCompile(`/portal/grants/([0-9a-f-]+)/revoke`).FindAllStringSubmatch(grants.body, -1)
	if len(m) != 2 {
		t.Fatalf("%d grants listed, want 2", len(m))
	}
	for _, g := range m {
		must(t, sup.post("/portal/grants/"+g[1]+"/revoke", url.Values{}), http.StatusSeeOther)
	}
	must(t, alphaViewer.get("/app/artefacts/"+roadmap+"/pages/1"), http.StatusNotFound)
	mustNot(t, alphaViewer.get("/app/suppliers/"+newco), "NEWCO-L1", "newco-roadmap.pdf")

	// 11. Submitting marked both campaigns answered, so no reminder goes.
	var open int
	if err := w.su.QueryRow(`SELECT count(*) FROM pqr.campaign WHERE supplier_id = $1 AND submitted_at IS NULL`, newco).Scan(&open); err != nil {
		t.Fatal(err)
	}
	if open != 0 {
		t.Fatalf("%d campaigns still open after submission", open)
	}
	count := func() int {
		n := 0
		for _, m := range w.mail.sent {
			if m.To == "sec@newco-pqr-test.com" && m.Tags["kind"] == "campaign" {
				n++
			}
		}
		return n
	}
	before, seededReminders := count(), len(w.mail.sent)
	w.work(t, sendDay.AddDate(0, 0, 8))
	if count() != before {
		t.Fatal("a reminder went after the supplier had submitted")
	}
	if len(w.mail.sent)-seededReminders != 4 {
		t.Fatalf("%d reminders for the four seeded campaigns, want 4", len(w.mail.sent)-seededReminders)
	}
	for _, m := range w.mail.sent[seededReminders:] {
		if !strings.Contains(m.E.Subject+m.E.Text, "week ago") {
			t.Fatalf("a seven-day reminder reads %q", m.E.Text)
		}
	}

	// 12. The audit trail holds every step, and its chain verifies: in the
	// database, and with the published verifier from the owner's download.
	jl := alphaOwner.get("/app/audit/export.jsonl")
	must(t, jl, http.StatusOK, "suppliers.import", "campaign.create", "campaign.send")
	mustNot(t, jl, "Beta", TB)
	rep, err := auditlog.Verify(strings.NewReader(jl.body), TA, auditlog.Anchor{Hash: auditlog.Genesis}, nil, nil)
	if err != nil || rep.Records == 0 {
		t.Fatalf("the owner's download does not verify: %+v %v", rep, err)
	}
	var bad sql.NullInt64
	if err := w.su.QueryRow(`SELECT first_bad FROM audit.verify($1)`, TA).Scan(&bad); err != nil {
		t.Fatal(err)
	}
	if bad.Valid {
		t.Fatalf("the audit chain breaks at row %d", bad.Int64)
	}
	// Delivery (Enterprise, on for the seeded tenants): the screen gives the
	// bucket policy that admits our worker under this organisation's prefix
	// only.
	w.s.AuditRole = "arn:aws:iam::111122223333:role/worker-task"
	must(t, alphaOwner.get("/app/audit"), http.StatusOK, "arn:aws:iam::111122223333:role/worker-task",
		"arn:aws:s3:::YOUR-BUCKET/pqr-audit/"+TA+"/*")
	alphaOwner.post("/app/audit/destination", url.Values{"bucket": {"alpha-siem"}})
	must(t, alphaOwner.get("/app/audit"), http.StatusOK, "s3://alpha-siem/pqr-audit/", "arn:aws:s3:::alpha-siem/pqr-audit/"+TA+"/*")
}
