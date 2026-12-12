package ratings

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Signed-handshake evidence stands in for an endpoint our probes cannot
// reach: when it passed, agrees with outside probes (or nothing outside
// reaches the endpoint), and is fresher than 45 days.
func TestSignedHandshakeInSnapshot(t *testing.T) {
	su, _, d, _ := setup(t)
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	// Alpha declares an internal file-transfer host nobody outside can reach.
	x(`INSERT INTO pqr.endpoint (supplier_id, tenant_id, host, port, protocol, role, source, attribution)
		VALUES ($1, $2, 'sftp.payroll-co.com', 443, 'tls', 'data', 'buyer', 'declared'),
		       ($1, $2, 'files.payroll-co.com', 443, 'tls', 'data', 'buyer', 'declared'),
		       ($1, $2, 'old.payroll-co.com', 443, 'tls', 'data', 'buyer', 'declared')`, sup, tA)
	obs := func(group string) []byte { return majority(group, "P-384") }
	for _, e := range []struct {
		host   string
		agrees any
		age    string
	}{{"sftp.payroll-co.com", nil, "1 day"}, {"files.payroll-co.com", false, "1 day"}, {"old.payroll-co.com", nil, "60 days"}} {
		x(`INSERT INTO pqr.handshake_evidence (supplier_id, tenant_id, protocol, endpoint, host, port, passed, checker, kex,
			record_key, record_sha256, observation, agrees, checked_at)
			VALUES ($1, $2, 'tls', $3, $3, 443, true, 'e4tls/1', 'X25519MLKEM768', 'k', 'h', $4, $5, now() - $6::interval)`,
			sup, tA, e.host, obs("X25519MLKEM768"), e.agrees, e.age)
	}
	var in *Input
	err := tenancy.Tx(context.Background(), d.DB, tenancy.ForTenant(tA), func(tx *sql.Tx) error {
		var err error
		in, err = Build(context.Background(), tx, d.bank(), tA, sup, time.Now().Truncate(time.Microsecond))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*score.KEX{}
	for _, e := range in.Snapshot.Endpoints {
		got[e.ID] = e.KEX
	}
	if k := got["sftp.payroll-co.com:443/tls"]; k == nil || k.Group != "X25519MLKEM768" {
		t.Errorf("fresh signed handshake not used: %+v", k)
	}
	if k := got["files.payroll-co.com:443/tls"]; k != nil {
		t.Errorf("a handshake outside probes contradict was used: %+v", k)
	}
	if k := got["old.payroll-co.com:443/tls"]; k != nil {
		t.Errorf("a 60-day-old handshake was used: %+v", k)
	}
	b, _ := json.Marshal(in.Snapshot)
	if len(b) == 0 {
		t.Fatal("snapshot")
	}
}
