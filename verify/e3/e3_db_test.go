package e3

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/convert"
	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/store/storetest"
	"github.com/paymanprime/rating_pqc/verify/cmvp"
)

const (
	sup    = "51515151-0000-4000-8000-000000000001"
	tenant = "aaaaaaaa-0000-4000-8000-000000000001"
)

type env struct {
	su, app *sql.DB
	svc     *Service
	objects map[string][]byte
	rescore []string
	moves   bool
	pages   map[string]string // certificate number -> fixture
}

func fixture(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func setup(t *testing.T) *env {
	t.Helper()
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	e := &env{su: su, app: app, objects: map[string][]byte{}, pages: map[string]string{"5301": "active", "4100": "historical"}}
	var fp map[string]string
	if err := json.Unmarshal(fixture(t, "../cbom/testdata/fingerprints.json"), &fp); err != nil {
		t.Fatal(err)
	}
	obs := func(o monitor.Obs) string { b, _ := json.Marshal(o); return string(b) }
	tlsObs := obs(monitor.Obs{Class: "tls|hybrid:X25519MLKEM768|ecdsa P-256", Summary: "X25519MLKEM768, TLS 1.3",
		KEX: &score.KEX{Protocol: "tls", Group: "X25519MLKEM768"},
		Facts: map[string]any{
			"p2":           map[string]string{"X25519MLKEM768": "supported", "X25519": "supported", "P-256": "supported", "P-384": "not_supported", "SecP256r1MLKEM768": "not_supported"},
			"p4":           map[string]string{"H1": "sh:X25519MLKEM768", "H2": "sh:X25519MLKEM768", "H3": "hrr:X25519MLKEM768", "H4": "hrr:X25519MLKEM768"},
			"chain_sha256": []string{fp["leaf"], fp["intermediate"]}}})
	sshObs := obs(monitor.SSHObs([]string{"mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s"}, true, "ssh-ed25519", 256, "SSH-2.0-OpenSSH_10.2"))
	privObs := obs(monitor.Obs{Class: "tls|classical:X25519|rsa 2048", KEX: &score.KEX{Protocol: "tls", Group: "X25519"}})
	for _, q := range []string{
		`INSERT INTO pqr.tenant (id, name) VALUES ('` + tenant + `', 'Bank A')`,
		`INSERT INTO pqr.supplier (id, name, domain) VALUES ('` + sup + `', 'Payroll', 'example.com')`,
		`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier) VALUES ('` + tenant + `', '` + sup + `', 1)`,
		`INSERT INTO pqr.endpoint (supplier_id, host, port, protocol, source, attribution) VALUES
		   ('` + sup + `', 'api.example.com', 443, 'tls', 'discovered', 'own'), ('` + sup + `', 'sftp.example.com', 22, 'ssh', 'discovered', 'own'),
		   ('` + sup + `', 'quiet.example.com', 8443, 'tls', 'discovered', 'own')`,
		`INSERT INTO pqr.endpoint (supplier_id, tenant_id, host, port, protocol, source, attribution) VALUES
		   ('` + sup + `', '` + tenant + `', 'private.example.com', 443, 'tls', 'buyer', 'declared')`,
		`INSERT INTO pqr.target (host, port, protocol) VALUES ('api.example.com', 443, 'tls'), ('sftp.example.com', 22, 'ssh'),
		   ('private.example.com', 443, 'tls'), ('quiet.example.com', 8443, 'tls')`,
		`INSERT INTO pqr.observation_state (target_id, majority, class) SELECT id, '` + tlsObs + `', 'x' FROM pqr.target WHERE host = 'api.example.com'`,
		`INSERT INTO pqr.observation_state (target_id, majority, class) SELECT id, '` + sshObs + `', 'x' FROM pqr.target WHERE host = 'sftp.example.com'`,
		`INSERT INTO pqr.observation_state (target_id, majority, class) SELECT id, '` + privObs + `', 'x' FROM pqr.target WHERE host = 'private.example.com'`,
	} {
		if _, err := su.Exec(q); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := strings.TrimPrefix(r.URL.Path, "/certificate/")
		name, ok := e.pages[n]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(fixture(t, "../cmvp/testdata/"+name+".html")) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)
	e.svc = &Service{DB: app,
		Get: func(_ context.Context, k string) ([]byte, error) {
			if b, ok := e.objects[k]; ok {
				return b, nil
			}
			return nil, errors.New("no such key")
		},
		CMVP:    &cmvp.Client{HTTP: srv.Client(), PageBase: srv.URL + "/certificate/", Mirror: "-"},
		Moves:   func(context.Context, string, float64, int) (bool, error) { return e.moves, nil },
		Sample:  func() bool { return false },
		Rescore: func(_ context.Context, _ *sql.Tx, s string) error { e.rescore = append(e.rescore, s); return nil },
	}
	return e
}

// answer stores a submitted answer, with an upload converted to text or JSON.
func (e *env) answer(t *testing.T, q, body string, upload []byte, submitted time.Time) string {
	t.Helper()
	var art any
	if upload != nil {
		sum := sha256.Sum256(upload)
		typ := convert.Identify(upload)
		var id string
		if err := e.su.QueryRow(`INSERT INTO pqr.artefact (supplier_id, filename, size, sha256, detected_type, state, pages)
			VALUES ($1, 'f', $2, $3, $4, 'converted', 0) RETURNING id::text`, sup, len(upload), hex.EncodeToString(sum[:]), typ).Scan(&id); err != nil {
			t.Fatal(err)
		}
		e.objects[convert.StructuredKey(id)] = upload
		art = id
	}
	var id string
	if err := e.su.QueryRow(`INSERT INTO pqr.answer (supplier_id, question_id, body, status, submitted_at, artefact_id)
		VALUES ($1, $2, $3, 'submitted', $4, $5)
		ON CONFLICT (supplier_id, question_id) DO UPDATE SET body = EXCLUDED.body, submitted_at = EXCLUDED.submitted_at, artefact_id = EXCLUDED.artefact_id
		RETURNING id::text`, sup, q, body, submitted, art).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

type graded struct {
	state, source, verifier string
	grade                   int
	sample                  bool
}

func (e *env) queue(t *testing.T, answer string) []graded {
	t.Helper()
	rs, err := e.su.Query(`SELECT state, source, coalesce(verifier, ''), coalesce(grade, -1), review_sample FROM pqr.grade_queue
		WHERE answer_id = $1 ORDER BY queued_at, state`, answer)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	var out []graded
	for rs.Next() {
		var g graded
		if err := rs.Scan(&g.state, &g.source, &g.verifier, &g.grade, &g.sample); err != nil {
			t.Fatal(err)
		}
		out = append(out, g)
	}
	return out
}

func (e *env) verification(t *testing.T, id string) (passed bool, summary, findings string) {
	t.Helper()
	if err := e.su.QueryRow(`SELECT passed, summary, findings::text FROM pqr.verification WHERE id = $1`, id).Scan(&passed, &summary, &findings); err != nil {
		t.Fatal(err)
	}
	return
}

// TestCBOM: the profile CBOM earns E3 against the observations; the grade is
// applied when it moves no band, and waits for the signer when it does.
// A privately declared endpoint is never compared.
func TestCBOM(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	id := e.answer(t, "L1", "", fixture(t, "../cbom/testdata/profile-1.7.json"), time.Now())
	out, err := e.svc.Verify(ctx, id)
	if err != nil || !out.Passed || out.Confirm || out.Kind != "cbom" {
		t.Fatalf("%+v %v", out, err)
	}
	passed, summary, findings := e.verification(t, out.Verification)
	if !passed || strings.Contains(findings, "private.example.com") || !strings.Contains(findings, "sftp.example.com:22") {
		t.Errorf("%v %s %s", passed, summary, findings)
	}
	t.Logf("%s", summary)
	if q := e.queue(t, id); len(q) != 2 || q[1] != (graded{"graded", "verifier", "cbom/1", 3, false}) || q[0].state != "superseded" {
		t.Errorf("queue: %+v", q)
	}
	if len(e.rescore) != 1 {
		t.Errorf("rescored %v", e.rescore)
	}
	// The same input again does nothing.
	if out, err := e.svc.Verify(ctx, id); err != nil || out.Skipped != "verified already" {
		t.Errorf("repeat: %+v %v", out, err)
	}
	// A grade that moves a band waits for the signer.
	e.moves = true
	id = e.answer(t, "L1", "", fixture(t, "../cbom/testdata/profile-1.6.json"), time.Now())
	out, err = e.svc.Verify(ctx, id)
	if err != nil || !out.Passed || !out.Confirm {
		t.Fatalf("%+v %v", out, err)
	}
	if q := e.queue(t, id); q[len(q)-1] != (graded{"queued", "verifier", "cbom/1", 3, false}) {
		t.Errorf("queue: %+v", q)
	}
	// A CBOM that claims a group not observed: a contradiction for C.
	id = e.answer(t, "L1", "", fixture(t, "../cbom/testdata/claims-cnsa-1.7.json"), time.Now())
	out, err = e.svc.Verify(ctx, id)
	if err != nil || out.Passed {
		t.Fatalf("%+v %v", out, err)
	}
	var n int
	e.su.QueryRow(`SELECT count(*) FROM pqr.contradiction WHERE answer_id = $1 AND observed LIKE '%SecP384r1MLKEM1024%'`, id).Scan(&n) //nolint:errcheck
	if n != 1 {
		t.Errorf("%d contradictions recorded", n)
	}
	// Not JSON CycloneDX: a failed verification, not an error.
	id = e.answer(t, "L1", "", []byte(`{"spdxVersion": "SPDX-2.3"}`), time.Now())
	if out, err := e.svc.Verify(ctx, id); err != nil || out.Passed || out.Verification == "" {
		t.Errorf("%+v %v", out, err)
	}
}

// TestConfig: exports against the observations (W-05's logic; the lab runs
// it against real servers).
func TestConfig(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	// Agrees: OpenSSL 3.6, the hybrid tuple first, then X25519 and P-256.
	id := e.answer(t, "A5", "", []byte("# pqr:endpoint api.example.com:443\nbuilt with OpenSSL 3.6.5\nssl_ecdh_curve X25519MLKEM768/X25519:P-256;\n"), time.Now())
	out, err := e.svc.Verify(ctx, id)
	if err != nil || !out.Passed {
		_, s, f := e.verification(t, out.Verification)
		t.Fatalf("%+v %v %s %s", out, err, s, f)
	}
	var rubric float64
	e.su.QueryRow(`SELECT rubric FROM pqr.verification WHERE id = $1`, out.Verification).Scan(&rubric) //nolint:errcheck
	if rubric != 1 {
		t.Errorf("A5 rubric %v", rubric)
	}
	// Claims server preference the server does not show.
	id = e.answer(t, "A5", "", []byte("# pqr:endpoint api.example.com:443\nssl_ecdh_curve X25519MLKEM768:X25519:P-256;\nssl_prefer_server_ciphers on;\n"), time.Now())
	out, err = e.svc.Verify(ctx, id)
	if err != nil || out.Passed {
		t.Fatalf("%+v %v", out, err)
	}
	// SSH: sshd -T output; one SSH endpoint, so it need not be named.
	id = e.answer(t, "L3", "", []byte("port 22\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256\n"), time.Now())
	if out, err = e.svc.Verify(ctx, id); err != nil || !out.Passed {
		_, s, f := e.verification(t, out.Verification)
		t.Fatalf("ssh: %+v %v %s %s", out, err, s, f)
	}
	// Two TLS endpoints and no name: the supplier is asked to name one.
	id = e.answer(t, "L3", "", []byte("ssl_ecdh_curve X25519;\n"), time.Now())
	if out, err = e.svc.Verify(ctx, id); err != nil || out.Passed {
		t.Fatalf("%+v %v", out, err)
	}
	if _, s, _ := e.verification(t, out.Verification); !strings.Contains(s, "pqr:endpoint") {
		t.Errorf("%s", s)
	}
	// A private endpoint is not one of the supplier's: refused, not compared.
	id = e.answer(t, "L3", "", []byte("# pqr:endpoint private.example.com:443\nssl_ecdh_curve X25519;\n"), time.Now())
	if out, err = e.svc.Verify(ctx, id); err != nil || out.Passed {
		t.Fatalf("%+v %v", out, err)
	}
	// An endpoint not yet observed waits, then is judged without.
	id = e.answer(t, "L3", "", []byte("# pqr:endpoint quiet.example.com:8443\nssl_ecdh_curve X25519;\n"), time.Now())
	if _, err = e.svc.Verify(ctx, id); !errors.Is(err, ErrWaiting) {
		t.Fatalf("%v", err)
	}
	if _, err := e.su.Exec(`INSERT INTO pqr.observation_state (target_id, majority, class) SELECT id, $1, 'x' FROM pqr.target WHERE host = 'quiet.example.com'`,
		`{"class":"tls|classical:X25519|rsa 2048","summary":"","kex":{"protocol":"tls","group":"X25519"}}`); err != nil {
		t.Fatal(err)
	}
	if _, err = e.svc.Verify(ctx, id); !errors.Is(err, ErrWaiting) {
		t.Fatalf("no P4 yet: %v", err)
	}
	id = e.answer(t, "L3", "", []byte("# pqr:endpoint quiet.example.com:8443\nssl_ecdh_curve X25519;\n"), time.Now().Add(-15*24*time.Hour))
	if out, err = e.svc.Verify(ctx, id); err != nil || out.Passed || out.Verification == "" {
		t.Fatalf("after the wait: %+v %v", out, err)
	}
}

// TestCMVP: W-06 through the service, the cache and the weekly re-check.
func TestCMVP(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	claim := "CMVP certificate #5301\nVendor: Example Software, Inc.\nModule: Example Crypto Provider based on the OpenSSL FIPS Provider\nAlgorithms: ML-KEM-768, AES-GCM\n"
	id := e.answer(t, "X1", claim, nil, time.Now())
	out, err := e.svc.Verify(ctx, id)
	if err != nil || !out.Passed {
		t.Fatalf("%+v %v", out, err)
	}
	var cert int
	e.su.QueryRow(`SELECT cmvp_cert FROM pqr.verification WHERE id = $1`, out.Verification).Scan(&cert) //nolint:errcheck
	if cert != 5301 {
		t.Errorf("cmvp_cert %d", cert)
	}
	id = e.answer(t, "I3", strings.Replace(claim, "5301", "4100", 1), nil, time.Now())
	if out, err = e.svc.Verify(ctx, id); err != nil || out.Passed {
		t.Fatalf("historical: %+v %v", out, err)
	}
	id = e.answer(t, "I3", strings.Replace(claim, "5301", "999", 1), nil, time.Now())
	if out, err = e.svc.Verify(ctx, id); err != nil || out.Passed || !strings.Contains(func() string { _, s, _ := e.verification(t, out.Verification); return s }(), "not found") {
		t.Fatalf("unknown certificate: %+v %v", out, err)
	}
	// The weekly re-check finds #5301 moved to historical: the supplier is re-scored.
	e.rescore = nil
	e.pages["5301"] = "active"
	if n, err := e.svc.Recheck(ctx); err != nil || n != 0 {
		t.Fatalf("unchanged: %d %v", n, err)
	}
	b := strings.ReplaceAll(string(fixture(t, "../cmvp/testdata/historical.html")), "4100", "5301")
	e.svc.CMVP.PageBase = func() string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(b)) })) //nolint:errcheck
		t.Cleanup(srv.Close)
		e.svc.CMVP.HTTP = srv.Client()
		return srv.URL + "/certificate/"
	}()
	if n, err := e.svc.Recheck(ctx); err != nil || n != 1 || len(e.rescore) == 0 {
		t.Fatalf("moved to historical: %d %v %v", n, err, e.rescore)
	}
	var status string
	e.su.QueryRow(`SELECT status FROM pqr.cmvp_certificate WHERE cert = 5301`).Scan(&status) //nolint:errcheck
	if status != "Historical" {
		t.Errorf("cached status %q", status)
	}
}
