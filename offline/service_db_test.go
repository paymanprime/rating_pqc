package offline

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/store/storetest"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// edContext is a test key in the signing service's shape.
type edContext struct{ k ed25519.PrivateKey }

func (e edContext) SignManifest(_ context.Context, msg []byte) (manifest.Signature, error) {
	return manifest.Signature{Alg: "Ed25519", KeyID: "offline-test", Sig: ed25519.Sign(e.k, msg)}, nil
}

const (
	tBank   = "7e000000-0000-4000-8000-000000000001"
	tOther  = "7e000000-0000-4000-8000-000000000002"
	sPay    = "50000000-0000-4000-8000-000000000001"
	uOwner  = "a0000000-0000-4000-8000-000000000001"
	uOther  = "a0000000-0000-4000-8000-000000000002"
	uSupply = "c0000000-0000-4000-8000-000000000001"
)

var (
	buyer    = tenancy.Principal{Tenant: tBank, User: uOwner, Role: tenancy.Owner, Actor: "user:ciso@bank.test"}
	other    = tenancy.Principal{Tenant: tOther, User: uOther, Role: tenancy.Owner, Actor: "user:ciso@other.test"}
	supplier = tenancy.Principal{Supplier: sPay, User: uSupply, Role: tenancy.Supplier, Actor: "user:it@payroll.test"}
)

// TestService: a buyer's batch issued, signed by the worker, run against
// TLS servers on the loopback interface, uploaded and accepted at E4; a
// refused upload spends nothing; a second upload is refused; a supplier's
// own run is E3; and the rules on who may issue and upload (O-1, X-06).
func TestService(t *testing.T) {
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	ctx := context.Background()
	f := setup(t)
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	x(`INSERT INTO pqr.tenant (id, name) VALUES ($1, 'Bank'), ($2, 'Other')`, tBank, tOther)
	x(`INSERT INTO pqr.tenant_flag (tenant_id, flag, enabled, changed_by) VALUES ($1, 'onprem', true, 't'), ($2, 'onprem', true, 't')`, tBank, tOther)
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'Payroll', 'payroll.test')`, sPay)
	x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ($1, $2, 1)`, tBank, sPay)
	x(`INSERT INTO pqr.app_user (id, email, tenant_id, role) VALUES ($1, 'ciso@bank.test', $2, 'owner'), ($3, 'ciso@other.test', $4, 'owner')`, uOwner, tBank, uOther, tOther)
	x(`INSERT INTO pqr.app_user (id, email, supplier_id, role) VALUES ($1, 'it@payroll.test', $2, 'supplier')`, uSupply, sPay)
	// The internal endpoints, declared by the buyer for this supplier.
	for _, tg := range f.targets {
		x(`INSERT INTO pqr.endpoint (supplier_id, tenant_id, host, port, protocol, source, attribution) VALUES ($1, $2, $3, 443, 'tls', 'buyer', 'declared')`, sPay, tBank, tg.Endpoint)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	s := &Service{DB: app, Alg: "Ed25519", Signers: []manifest.ContextSigner{edContext{priv}}, Now: func() time.Time { return now },
		Verifier: func(alg, kid string, msg, sig []byte) bool { return alg == "Ed25519" && ed25519.Verify(pub, msg, sig) }}
	var rescored []string
	s.Rescore = func(_ context.Context, _ *sql.Tx, sup string) error { rescored = append(rescored, sup); return nil }
	targets := make([]Target, len(f.targets))
	copy(targets, f.targets)

	// Who may issue: the buyer, for a supplier on its list, for endpoints of
	// that supplier; not another tenant; not for an endpoint that is not one.
	if _, err := s.Issue(ctx, other, sPay, targets, 2, 14); err == nil {
		t.Error("a tenant without the supplier on its list issued a batch")
	}
	if _, err := s.Issue(ctx, buyer, sPay, []Target{{Endpoint: "elsewhere.test"}}, 2, 14); err == nil || !strings.Contains(err.Error(), "not one of the supplier") {
		t.Errorf("an endpoint not the supplier's: %v", err)
	}
	if _, err := s.Issue(ctx, buyer, sPay, targets, 2, 30); err == nil {
		t.Error("a batch for 30 days")
	}
	id, err := s.Issue(ctx, buyer, sPay, targets, 2, 14)
	if err != nil {
		t.Fatal(err)
	}
	// Not yet signed: an upload is refused without spending anything.
	if _, err := s.Accept(ctx, buyer, id, []byte("{}\n")); !errors.Is(err, ErrRefused) {
		t.Errorf("an upload of an unsigned batch: %v", err)
	}
	if n, err := s.SignPending(ctx); err != nil || n != 1 {
		t.Fatalf("signed %d: %v", n, err)
	}
	var bj, signed []byte
	if err := su.QueryRow(`SELECT batch_json, signed FROM pqr.offline_batch WHERE id = $1`, id).Scan(&bj, &signed); err != nil {
		t.Fatal(err)
	}
	b, err := Open(bj, signed, "Ed25519", s.Verifier)
	if err != nil {
		t.Fatal(err)
	}
	// The addresses inside the operator's network: the loopback servers.
	for i := range b.Targets {
		b.Targets[i].Addr = f.targets[i].Addr
	}
	good := Encode(Run(b, bj, prove, time.Now))
	spent := func() int {
		var n int
		if err := su.QueryRow(`SELECT count(*) FROM pqr.offline_challenge WHERE batch_id = $1 AND used_at IS NOT NULL`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// One attempt left out: refused whole, nothing spent, the reason kept
	// (with the unsigned batch's, three refusals by the end).
	l, _ := Decode(good)
	cut := append(append([]Entry{}, l[:1]...), l[2:]...)
	prev := Genesis(bj, b.ID)
	for i := range cut {
		cut[i].N, cut[i].Prev = i+1, prev
		cut[i].Hash = Link(prev, cut[i])
		prev = cut[i].Hash
	}
	if _, err := s.Accept(ctx, buyer, id, Encode(cut)); err == nil || !strings.Contains(err.Error(), "not accounted for") {
		t.Errorf("a short log: %v", err)
	}
	// A record whose handshake fails late: the earlier spends roll back too.
	bad, _ := Decode(good)
	bad[len(bad)-3].Record.ToClient = bad[len(bad)-3].Record.ToClient[:20] // the fifth endpoint's attempts failed; this is the fourth's
	prev = Genesis(bj, b.ID)
	for i := range bad {
		bad[i].Prev = prev
		bad[i].Hash = Link(prev, bad[i])
		prev = bad[i].Hash
	}
	if _, err := s.Accept(ctx, buyer, id, Encode(bad)); !errors.Is(err, ErrRefused) {
		t.Errorf("a broken handshake: %v", err)
	}
	if n := spent(); n != 0 {
		t.Fatalf("refused uploads spent %d challenges", n)
	}
	var refusals int
	var last string
	if err := su.QueryRow(`SELECT refusals, last_refusal FROM pqr.offline_batch WHERE id = $1`, id).Scan(&refusals, &last); err != nil || refusals != 3 || last == "" {
		t.Errorf("refusals %d %q %v", refusals, last, err)
	}
	// Another tenant cannot upload to it.
	if _, err := s.Accept(ctx, other, id, good); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("another tenant's upload: %v", err)
	}
	// The run as it happened: accepted at E4.
	out, err := s.Accept(ctx, buyer, id, good)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range out.Results {
		t.Logf("%-20s attempts %d succeeded %d group %-15s grade E%d", r.Endpoint, r.Attempts, r.Succeeded, r.GroupName, r.Grade)
	}
	rows, err := su.Query(`SELECT endpoint, passed, coalesce(kex, ''), grade, tenant_id::text FROM pqr.handshake_evidence WHERE batch_id = $1 ORDER BY endpoint`, id)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for rows.Next() {
		var ep, kex, ten string
		var passed bool
		var grade int
		if err := rows.Scan(&ep, &passed, &kex, &grade, &ten); err != nil {
			t.Fatal(err)
		}
		if grade != 4 || ten != tBank {
			t.Errorf("%s: grade %d tenant %s", ep, grade, ten)
		}
		got[ep] = kex
		if !passed {
			got[ep] = "unreachable"
		}
	}
	rows.Close()
	want := map[string]string{"erp.internal.test": "X25519MLKEM768", "hr.internal.test": "X25519", "pay.internal.test": "P-384",
		"files.internal.test": "X25519", "old.internal.test": "unreachable"}
	if js, _ := json.Marshal(got); string(js) != func() string { b, _ := json.Marshal(want); return string(b) }() {
		t.Errorf("stored %v, want %v", got, want)
	}
	if len(rescored) != 1 || rescored[0] != sPay {
		t.Errorf("rescored %v", rescored)
	}
	// The same upload again: refused, the batch is spent.
	if _, err := s.Accept(ctx, buyer, id, good); err == nil || !strings.Contains(err.Error(), "accepted already") {
		t.Errorf("a second upload: %v", err)
	}

	// The supplier's own run: E3, never counted in ratings, no rescore.
	sid, err := s.Issue(ctx, supplier, sPay, targets[:1], 1, 7)
	if err == nil {
		t.Fatal("the supplier issued a batch for an endpoint the buyer declared")
	}
	x(`INSERT INTO pqr.endpoint (supplier_id, host, port, protocol, source, attribution) VALUES ($1, 'erp.internal.test', 443, 'tls', 'supplier', 'own')`, sPay)
	if sid, err = s.Issue(ctx, supplier, sPay, targets[:1], 1, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SignPending(ctx); err != nil {
		t.Fatal(err)
	}
	if err := su.QueryRow(`SELECT batch_json, signed FROM pqr.offline_batch WHERE id = $1`, sid).Scan(&bj, &signed); err != nil {
		t.Fatal(err)
	}
	sb, _ := Open(bj, signed, "Ed25519", s.Verifier)
	sb.Targets[0].Addr = f.targets[0].Addr
	if _, err := s.Accept(ctx, buyer, sid, Encode(Run(sb, bj, prove, time.Now))); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("the buyer uploaded the supplier's batch: %v", err)
	}
	so, err := s.Accept(ctx, supplier, sid, Encode(Run(sb, bj, prove, time.Now)))
	if err != nil || so.Results[0].Grade != 3 {
		t.Fatalf("the supplier's run: %+v %v", so, err)
	}
	if len(rescored) != 1 {
		t.Error("a supplier's own run rescored")
	}
	// Past the deadline, a batch lapses.
	lid, err := s.Issue(ctx, buyer, sPay, targets[:1], 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	x(`UPDATE pqr.offline_batch SET issued_at = issued_at - interval '9 days', expires_at = expires_at - interval '9 days', deadline = deadline - interval '9 days' WHERE id = $1`, lid)
	if _, err := s.SignPending(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Accept(ctx, buyer, lid, good); err == nil || !strings.Contains(err.Error(), "deadline") {
		t.Errorf("a lapsed batch: %v", err)
	}
	// Without the Enterprise feature, a buyer issues nothing.
	x(`UPDATE pqr.tenant_flag SET enabled = false WHERE tenant_id = $1 AND flag = 'onprem'`, tBank)
	if _, err := s.Issue(ctx, buyer, sPay, targets, 1, 7); err == nil || !strings.Contains(err.Error(), "Enterprise") {
		t.Errorf("issued without the feature: %v", err)
	}
	_ = tls.VersionTLS13
}
