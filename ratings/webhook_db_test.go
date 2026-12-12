package ratings

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/webhook"
)

// A new rating and a new triage class reach the buyer's webhooks; a
// re-score that changes nothing does not; a published event re-scores
// everything and reaches every webhook that asked for it.
func TestWebhookEvents(t *testing.T) {
	su, app, d, _ := setup(t)
	ctx := context.Background()
	var owner string
	if err := su.QueryRow(`SELECT id::text FROM pqr.app_user WHERE email = 'owner@alpha.example'`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if _, err := su.Exec(`INSERT INTO pqr.webhook (tenant_id, url, events, secret, created_by)
		VALUES ($1, 'https://hooks.alpha.example/pqr', '{rating.changed,triage.changed,event.published}', $2, $3)`, tA, make([]byte, 32), owner); err != nil {
		t.Fatal(err)
	}
	events := func() map[string]int {
		rs, err := su.Query(`SELECT event, count(*) FROM pqr.webhook_delivery GROUP BY event`)
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		out := map[string]int{}
		for rs.Next() {
			var e string
			var n int
			_ = rs.Scan(&e, &n)
			out[e] = n
		}
		return out
	}
	if _, err := jobq.Insert(ctx, app, KindRescoreSupplier, "w1", supplierArgs{Supplier: sup}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	runJobs(t, d)
	if e := events(); e[webhook.RatingChanged] != 1 || e[webhook.TriageChanged] != 1 || len(e) != 2 {
		t.Fatalf("after the first rating: %v", e)
	}
	var body []byte
	_ = su.QueryRow(`SELECT body FROM pqr.webhook_delivery WHERE event = 'rating.changed'`).Scan(&body)
	var env webhook.Envelope
	var ev RatingEvent
	if err := json.Unmarshal(body, &env); err != nil || json.Unmarshal(env.Data, &ev) != nil || env.Tenant != tA || ev.Supplier != sup ||
		ev.Band == "" || ev.PreviousBand != "" || !strings.HasPrefix(env.ID, "evt_") {
		t.Errorf("%s", body)
	}
	// The same inputs a minute later: no change, no delivery.
	d.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if _, err := jobq.Insert(ctx, app, KindRescoreSupplier, "w2", supplierArgs{Supplier: sup}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	runJobs(t, d)
	if e := events(); e[webhook.RatingChanged] != 1 || e[webhook.TriageChanged] != 1 {
		t.Fatalf("after an unchanged re-score: %v", e)
	}
	// An event published (cmd/admin queues the job): the webhook hears of it
	// and every rating is computed again.
	if _, err := su.Exec(`INSERT INTO pqr.event (id, title, announced, enforced, scope, source) VALUES ('test-rule', 'A test rule',
		now() - interval '1 hour', now() + interval '90 days', '{ca-key:ecdsa-p256,kex:classical}', 'https://example.com/rule')`); err != nil {
		t.Fatal(err)
	}
	if _, err := jobq.Insert(ctx, app, KindEventPublished, "test-rule", EventArgs{Event: "test-rule"}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	d.Now = func() time.Time { return time.Now().Add(4 * time.Minute) }
	var before int
	_ = su.QueryRow(`SELECT count(*) FROM pqr.rating`).Scan(&before)
	runJobs(t, d)
	var after int
	_ = su.QueryRow(`SELECT count(*) FROM pqr.rating`).Scan(&after)
	if e := events(); e[webhook.EventPublished] != 1 || after != before+2 {
		t.Fatalf("after the event: %v, %d ratings then %d", e, before, after)
	}
	_ = su.QueryRow(`SELECT body FROM pqr.webhook_delivery WHERE event = 'event.published'`).Scan(&body)
	if !strings.Contains(string(body), `"scope":["ca-key:ecdsa-p256","kex:classical"]`) || !strings.Contains(string(body), `"id":"test-rule"`) {
		t.Errorf("%s", body)
	}
}
