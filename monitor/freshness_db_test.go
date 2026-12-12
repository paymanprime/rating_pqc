package monitor

import (
	"context"
	"testing"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

// TestFreshness (X-11): the share of monitored endpoints observed within 26
// hours, and the suppliers monitored, counted without any tenant's list
// leaving.
func TestFreshness(t *testing.T) {
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	for _, q := range []string{
		`INSERT INTO pqr.tenant (id, name) VALUES ('7e000000-0000-4000-8000-000000000001', 'Bank')`,
		`INSERT INTO pqr.supplier (id, name, domain) VALUES ('50000000-0000-4000-8000-000000000001', 'A', 'a.example'), ('50000000-0000-4000-8000-000000000002', 'B', 'b.example')`,
		`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ('7e000000-0000-4000-8000-000000000001', '50000000-0000-4000-8000-000000000001', 1)`,
	} {
		if _, err := su.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for i, h := range []string{"fresh.a.example", "stale.a.example", "never.a.example", "removed.a.example"} {
		if _, err := su.Exec(`INSERT INTO pqr.endpoint (supplier_id, host, port, protocol, source, attribution, removed_at)
			VALUES ('50000000-0000-4000-8000-000000000001', $1, 443, 'tls', 'discovered', 'own', CASE WHEN $2 = 3 THEN now() END)`, h, i); err != nil {
			t.Fatal(err)
		}
		if _, err := su.Exec(`INSERT INTO pqr.target (host, port, protocol) VALUES ($1, 443, 'tls')`, h); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := su.Exec(`INSERT INTO pqr.observation_state (target_id, observed_at) SELECT id, CASE host WHEN 'fresh.a.example' THEN now() - interval '2 hours'
		ELSE now() - interval '30 hours' END FROM pqr.target WHERE host IN ('fresh.a.example', 'stale.a.example', 'removed.a.example')`); err != nil {
		t.Fatal(err)
	}
	d := &Deps{DB: app}
	f, err := d.ReadFreshness(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if f.Wanted != 3 || f.Fresh != 1 || f.Suppliers != 1 || f.Percent() < 33 || f.Percent() > 34 {
		t.Errorf("%+v %.1f%%", f, f.Percent())
	}
	got := map[string]float64{}
	d.Metric = func(_ context.Context, name string, v float64) { got[name] = v }
	if err := d.freshness(context.Background(), nil, jobq.Job{}); err != nil {
		t.Fatal(err)
	}
	if got["SuppliersMonitored"] != 1 || got["EndpointsMonitored"] != 3 {
		t.Errorf("metrics %v", got)
	}
}
