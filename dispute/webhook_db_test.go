package dispute

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/paymanprime/rating_pqc/webhook"
)

// dispute.updated goes to the webhooks of every buyer with the supplier on
// its list, carrying what those buyers may see of the dispute.
func TestDisputeWebhook(t *testing.T) {
	e := setup(t)
	var owner string
	if err := e.su.QueryRow(`SELECT id::text FROM pqr.app_user WHERE email = 'owner@bank.example'`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if _, err := e.su.Exec(`INSERT INTO pqr.webhook (tenant_id, url, events, secret, created_by)
		VALUES ($1, 'https://hooks.bank.example/pqr', '{dispute.updated}', $2, $3)`, tenant, make([]byte, 32), owner); err != nil {
		t.Fatal(err)
	}
	id := e.open(t, Input{Subject: "grade", Finding: "L1 graded E1", Reason: "Our CBOM is signed."})
	if err := Updated(context.Background(), e.app, id, "open"); err != nil {
		t.Fatal(err)
	}
	if err := e.run(t, e.jobs.webhook, id); err != nil {
		t.Fatal(err)
	}
	var body []byte
	if err := e.su.QueryRow(`SELECT body FROM pqr.webhook_delivery WHERE tenant_id = $1 AND event = 'dispute.updated'`, tenant).Scan(&body); err != nil {
		t.Fatal(err)
	}
	var env webhook.Envelope
	var ev UpdatedEvent
	if json.Unmarshal(body, &env) != nil || json.Unmarshal(env.Data, &ev) != nil || ev.Dispute != id || ev.State != "open" ||
		ev.Finding != "L1 graded E1" || ev.URL != "https://pqr.test/app/suppliers/"+sup {
		t.Errorf("%s", body)
	}
	var reason int
	e.su.QueryRow(`SELECT count(*) FROM pqr.webhook_delivery WHERE position('signed' in convert_from(body, 'UTF8')) > 0`).Scan(&reason) //nolint:errcheck
	if reason != 0 {
		t.Error("the supplier's reason went to the webhook")
	}
}
