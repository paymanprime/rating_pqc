package export

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/export/pack"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

const (
	tA  = "aaaaaaaa-0000-4000-8000-000000000001"
	tB  = "bbbbbbbb-0000-4000-8000-000000000002"
	sup = "51515151-0000-4000-8000-000000000001"
	sB  = "53535353-0000-4000-8000-000000000003"
)

type edSigner struct{ k ed25519.PrivateKey }

func (e edSigner) SignManifest(_ context.Context, msg []byte) (manifest.Signature, error) {
	return manifest.Signature{Alg: "Ed25519", KeyID: "test", Sig: ed25519.Sign(e.k, msg)}, nil
}

// A pack as of a date holds the buyer's own suppliers, ratings, open actions
// and evidence, as PDF, CSV and JSON, under a manifest that verifies; nothing
// of another buyer's is in it.
func TestBuildPack(t *testing.T) {
	typst := os.Getenv("PQR_TYPST")
	if typst == "" {
		if os.Getenv("PQR_REQUIRE_TYPST") != "" {
			t.Fatal("PQR_TYPST is not set")
		}
		t.Skip("no typst")
	}
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	x(`INSERT INTO pqr.tenant (id, name) VALUES ($1, 'Alpha Bank'), ($2, 'Beta Insurer')`, tA, tB)
	x(`INSERT INTO pqr.supplier (id, name, domain) VALUES ($1, 'Payroll Co', 'payroll.example'), ($2, 'BETA-ONLY-SUPPLIER', 'b.example')`, sup, sB)
	x(`INSERT INTO pqr.tenant_supplier (tenant_id, supplier_id, tier, label) VALUES ($1, $2, 1, 'payroll'), ($3, $4, 1, 'BETA-LABEL')`, tA, sup, tB, sB)
	x(`INSERT INTO pqr.rating_snapshot (id, tenant_id, supplier_id, body, sha256) VALUES ('s1', $1, $2, '{}', 'h'), ('s2', $1, $2, '{}', 'h'), ('s3', $3, $4, '{}', 'h')`, tA, sup, tB, sB)
	for _, r := range []struct {
		tenant, sup, snap, asOf, band string
		score                         float64
	}{{tA, sup, "s1", "2027-03-01", "D", 40}, {tA, sup, "s2", "2027-03-20", "B", 70}, {tB, sB, "s3", "2027-03-01", "A", 90}} {
		x(`INSERT INTO pqr.rating (tenant_id, supplier_id, score, lo, hi, band, coverage, covered, applicable, s, neff, bits, method, profile,
			profile_hash, snapshot, triage_class, triage_reason, priority, as_of, findings, observed_part, attested_part)
			VALUES ($1, $2, $3::numeric, $3::numeric - 5, $3::numeric + 5, $4, 0.5, 5, 10, '[]', 2, 'b', '1.0.0', 'cnsa-aligned@0.9.0', 'h', $5, 'T1', 'TRIAGE-REASON', 0.6, $6,
			'[{"code": "ROLE", "ref": "files.payroll.example:443/tls", "detail": "role unconfirmed"}]', $3::numeric / 2, $3::numeric / 2)`,
			r.tenant, r.sup, r.score, r.band, r.snap, r.asOf)
	}
	x(`INSERT INTO pqr.export (id, tenant_id, as_of, requested_by) VALUES ('e0000000-0000-4000-8000-000000000001', $1, '2027-03-15', $2)`, tA, sup)
	var stored map[string][]byte = map[string][]byte{}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	j := &Jobs{DB: app, Bank: evidence.Default(), PDF: report.PDFRenderer{Typst: typst, Timeout: time.Minute},
		Put:     func(_ context.Context, k, _ string, b []byte) error { stored[k] = b; return nil },
		Signers: []manifest.ContextSigner{edSigner{priv}}, Now: func() time.Time { return time.Date(2027, 3, 21, 9, 0, 0, 0, time.UTC) }}
	if err := j.Build(context.Background(), tA, "e0000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	var state string
	var n int
	if err := su.QueryRow(`SELECT state, files FROM pqr.export WHERE tenant_id = $1`, tA).Scan(&state, &n); err != nil || state != "ready" || n != 17 {
		t.Fatalf("%s %d %v", state, n, err)
	}
	b := stored[Key(tA, "e0000000-0000-4000-8000-000000000001")]
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	var signed []byte
	for _, f := range z.File {
		r, _ := f.Open()
		body, _ := io.ReadAll(r)
		r.Close()
		switch f.Name {
		case pack.ManifestName:
			signed = body
		case "README.txt":
		default:
			files[f.Name] = body
		}
	}
	m, err := manifest.Verify(signed, files, "Ed25519", func(alg, kid string, msg, sig []byte) bool {
		return ed25519.Verify(priv.Public().(ed25519.PublicKey), msg, sig)
	})
	if err != nil || m.Tenant != tA || m.Method != "1.0.0" {
		t.Fatalf("%v %+v", err, m)
	}
	all := ""
	for name, body := range files {
		if strings.HasSuffix(name, ".pdf") && !bytes.HasPrefix(body, []byte("%PDF-")) {
			t.Errorf("%s is not a PDF", name)
		}
		all += string(body)
	}
	// As of 15 March: the 1 March rating (band D, 40), not the 20 March one.
	triage := string(files["triage/triage.csv"])
	if !strings.Contains(triage, "Payroll Co,payroll,D,40,") || strings.Contains(triage, ",B,70,") {
		t.Errorf("triage as of the date:\n%s", triage)
	}
	if !strings.Contains(string(files["actions/actions.csv"]), "role unconfirmed") {
		t.Errorf("actions:\n%s", files["actions/actions.csv"])
	}
	for _, leak := range []string{"BETA-ONLY-SUPPLIER", "BETA-LABEL", tB} {
		if strings.Contains(all, leak) {
			t.Errorf("the pack holds %s", leak)
		}
	}
	// Built again, the pack is not rebuilt: the export is ready.
	if err := j.Build(context.Background(), tA, "e0000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
}

// Without a signing service the export fails at once, with a reason the
// buyer may read.
func TestBuildUnsigned(t *testing.T) {
	su := storetest.New(t)
	app, _ := storetest.Roles(t, su)
	if _, err := su.Exec(`INSERT INTO pqr.tenant (id, name) VALUES ($1, 'Alpha Bank')`, tA); err != nil {
		t.Fatal(err)
	}
	if _, err := su.Exec(`INSERT INTO pqr.export (id, tenant_id, as_of, requested_by) VALUES ('e0000000-0000-4000-8000-000000000002', $1, '2027-03-15', $1)`, tA); err != nil {
		t.Fatal(err)
	}
	j := &Jobs{DB: app}
	err := j.run(context.Background(), nil, jobq.Job{Args: []byte(`{"export": "e0000000-0000-4000-8000-000000000002", "tenant": "` + tA + `"}`), Attempt: 1})
	if err == nil {
		t.Fatal("built without a signer")
	}
	var state, msg string
	su.QueryRow(`SELECT state, error FROM pqr.export WHERE tenant_id = $1`, tA).Scan(&state, &msg) //nolint:errcheck
	if state != "failed" || !strings.Contains(msg, "cannot be signed") {
		t.Errorf("%s %q", state, msg)
	}
}
