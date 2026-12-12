package webhook

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/store/storetest"
	"github.com/paymanprime/rating_pqc/tenancy"
	"github.com/paymanprime/rating_pqc/web/api/apiauth"
)

const (
	tA  = "aaaaaaaa-0000-4000-8000-000000000001"
	tB  = "bbbbbbbb-0000-4000-8000-000000000002"
	uA  = "aaaaaaaa-1111-4000-8000-000000000001"
	sup = "51515151-0000-4000-8000-000000000001"
)

func TestValidURL(t *testing.T) {
	for _, u := range []string{"https://hooks.example.com/pqr", "https://hooks.example.com:443/a?b=c"} {
		if err := ValidURL(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"http://hooks.example.com/", "https://10.0.0.1/", "https://[::1]/", "https://hooks.example.com:8443/",
		"https://user:pw@hooks.example.com/", "https://localhost/", "https://metadata.google.internal/", "https://x.example.com/#f", "ftp://x.example/"} {
		if ValidURL(u) == nil {
			t.Errorf("%s accepted", u)
		}
	}
	for n, want := range map[int]time.Duration{1: 30 * time.Second, 2: time.Minute, 5: 8 * time.Minute, 9: 2 * time.Hour, 30: 2 * time.Hour} {
		if got := Backoff(n); got != want {
			t.Errorf("Backoff(%d) = %v, want %v", n, got, want)
		}
	}
	// The sender's client refuses our own networks after resolution.
	_, err := Client().Get("https://127.0.0.1/")
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("loopback: %v", err)
	}
}

type receiver struct {
	mu     sync.Mutex
	status int
	got    []*http.Request
	bodies [][]byte
}

func (rv *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rv.mu.Lock()
	defer rv.mu.Unlock()
	b, _ := io.ReadAll(r.Body)
	rv.got, rv.bodies = append(rv.got, r), append(rv.bodies, b)
	w.WriteHeader(rv.status)
}

// Events reach the webhooks that asked for them, signed; failures retry with
// backoff and give up after 24 hours; a rotation signs with both secrets.
func TestPublishAndDeliver(t *testing.T) {
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	secret, old := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	x(`INSERT INTO pqr.tenant (id, name) VALUES ($1, 'Alpha'), ($2, 'Beta')`, tA, tB)
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'Payroll', 'payroll.example')`, sup)
	x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ($1, $2, 1)`, tA, sup)
	x(`INSERT INTO pqr.webhook (id, tenant_id, url, events, secret, created_by) VALUES
		('11111111-0000-4000-8000-00000000000a', $1, 'https://example.com/hook', '{rating.changed,dispute.updated}', $3, $4),
		('11111111-0000-4000-8000-00000000000b', $2, 'https://example.com/beta', '{rating.changed,event.published}', $3, $4)`, tA, tB, secret, uA)
	ctx := context.Background()
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	pub := func(p tenancy.Principal, f func(tx *sql.Tx) error) {
		t.Helper()
		if err := tenancy.Tx(ctx, app, p, f); err != nil {
			t.Fatal(err)
		}
	}
	pub(tenancy.ForTenant(tA), func(tx *sql.Tx) error {
		if err := Publish(ctx, tx, tA, TriageChanged, map[string]string{"x": "y"}, now); err != nil { // not subscribed
			return err
		}
		return Publish(ctx, tx, tA, RatingChanged, map[string]any{"supplier": sup, "band": "C"}, now)
	})
	pub(tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		if err := PublishSupplier(ctx, tx, sup, DisputeUpdated, map[string]string{"dispute": "d1"}, now); err != nil {
			return err
		}
		return PublishAll(ctx, tx, EventPublished, map[string]string{"event": "chrome-cutoff"}, now)
	})
	count := func(q string, args ...any) int {
		var n int
		if err := su.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	x(`UPDATE pqr.webhook_delivery SET created_at = $1`, now)
	if n := count(`SELECT count(*) FROM pqr.webhook_delivery WHERE tenant_id = $1`, tA); n != 2 {
		t.Errorf("Alpha: %d deliveries", n)
	}
	if n := count(`SELECT count(*) FROM pqr.webhook_delivery WHERE tenant_id = $1 AND event = 'event.published'`, tB); n != 1 {
		t.Errorf("Beta: %d deliveries", n)
	}
	if n := count(`SELECT count(*) FROM job WHERE kind = $1`, KindDeliver); n != 3 {
		t.Errorf("%d jobs", n)
	}
	// A buyer's own principal cannot queue deliveries.
	err := tenancy.Tx(ctx, app, tenancy.Principal{Tenant: tA, User: uA, Role: tenancy.Owner, Actor: "user:a"}, func(tx *sql.Tx) error {
		return Publish(ctx, tx, tA, RatingChanged, 1, now)
	})
	if err == nil {
		t.Error("an owner queued a delivery")
	}

	rv := &receiver{status: 200}
	srv := httptest.NewTLSServer(rv)
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, ServerName: "example.com"}
	clock := now
	s := &Sender{DB: app, Client: &http.Client{Transport: tr}, Now: func() time.Time { return clock }}
	var dA string
	su.QueryRow(`SELECT id FROM pqr.webhook_delivery WHERE tenant_id = $1 AND event = 'rating.changed'`, tA).Scan(&dA) //nolint:errcheck
	wait, err := s.Deliver(ctx, dA)
	if err != nil || wait != 0 || len(rv.got) != 1 {
		t.Fatalf("%v %v %d", wait, err, len(rv.got))
	}
	r := rv.got[0]
	if err := apiauth.Verify(secret, r.Header.Get("PQR-Signature"), rv.bodies[0], clock, &apiauth.Replay{}); err != nil {
		t.Errorf("signature: %v (%s)", err, r.Header.Get("PQR-Signature"))
	}
	var env Envelope
	if err := json.Unmarshal(rv.bodies[0], &env); err != nil || env.Type != RatingChanged || env.Tenant != tA || !strings.Contains(string(env.Data), `"band":"C"`) ||
		r.Header.Get("PQR-Event") != RatingChanged || !strings.Contains(r.Header.Get("PQR-Signature"), "id="+dA) {
		t.Errorf("%s %+v", rv.bodies[0], r.Header)
	}
	if n := count(`SELECT count(*) FROM pqr.webhook_delivery WHERE id = $1 AND delivered_at IS NOT NULL AND attempts = 1`, dA); n != 1 {
		t.Error("not marked delivered")
	}
	if w, _ := s.Deliver(ctx, dA); w != 0 || len(rv.got) != 1 {
		t.Error("a delivered event was sent again")
	}

	// A failing receiver: retried with backoff, given up after 24 hours.
	rv.status = 503
	x(`UPDATE pqr.webhook SET old_secret = $2, rotated_at = now(), secret = $3 WHERE id = $1`, "11111111-0000-4000-8000-00000000000a", secret, old)
	var dD string
	su.QueryRow(`SELECT id FROM pqr.webhook_delivery WHERE tenant_id = $1 AND event = 'dispute.updated'`, tA).Scan(&dD) //nolint:errcheck
	wait, err = s.Deliver(ctx, dD)
	if err != nil || wait != 30*time.Second {
		t.Fatalf("%v %v", wait, err)
	}
	h := rv.got[1].Header.Get("PQR-Signature")
	if strings.Count(h, "v1=") != 2 || apiauth.Verify(secret, h, rv.bodies[1], clock, nil) != nil || apiauth.Verify(old, h, rv.bodies[1], clock, nil) != nil {
		t.Errorf("rotation: %s", h)
	}
	var status int
	var msg string
	su.QueryRow(`SELECT last_status, last_error FROM pqr.webhook_delivery WHERE id = $1`, dD).Scan(&status, &msg) //nolint:errcheck
	if status != 503 || msg != "HTTP 503" {
		t.Errorf("%d %q", status, msg)
	}
	clock = now.Add(GiveUp - 30*time.Second)
	if wait, err = s.Deliver(ctx, dD); err != nil || wait != 0 {
		t.Fatalf("%v %v", wait, err)
	}
	if n := count(`SELECT count(*) FROM pqr.webhook_delivery WHERE id = $1 AND failed_at IS NOT NULL AND attempts = 2`, dD); n != 1 {
		t.Error("not given up")
	}
	// A disabled webhook's deliveries fail at once.
	x(`UPDATE pqr.webhook SET disabled_at = now() WHERE id = '11111111-0000-4000-8000-00000000000b'`)
	var dB string
	su.QueryRow(`SELECT id FROM pqr.webhook_delivery WHERE tenant_id = $1`, tB).Scan(&dB) //nolint:errcheck
	if wait, err = s.Deliver(ctx, dB); err != nil || wait != 0 || len(rv.got) != 3 {
		t.Fatalf("%v %v %d", wait, err, len(rv.got))
	}
	su.QueryRow(`SELECT last_error FROM pqr.webhook_delivery WHERE id = $1 AND failed_at IS NOT NULL`, dB).Scan(&msg) //nolint:errcheck
	if msg != "the webhook was disabled" {
		t.Errorf("%q", msg)
	}
}
