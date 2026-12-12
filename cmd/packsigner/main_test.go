package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/auditlog"
	"github.com/paymanprime/rating_pqc/export"
	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/export/sign"
)

type fake struct {
	n   int
	ctx []string
}

func (f *fake) SignManifest(ctx context.Context, msg []byte) (manifest.Signature, error) {
	return f.SignContext(ctx, manifest.Context, msg)
}

func (f *fake) SignContext(_ context.Context, c string, msg []byte) (manifest.Signature, error) {
	f.n++
	f.ctx = append(f.ctx, c)
	return manifest.Signature{Alg: "ML-DSA-65", KeyID: "pqr-export-2027:0123456789abcdef", Sig: []byte("sig:" + string(msg[:8]))}, nil
}

type fakeEd struct{ n int }

func (f *fakeEd) Sign(_ context.Context, msg []byte) (manifest.Signature, error) {
	f.n++
	return manifest.Signature{Alg: "Ed25519", KeyID: "pqr-audit-ed25519-2027:0123456789abcdef", Sig: []byte("ed:" + string(msg[:8]))}, nil
}

func req(t *testing.T, msg []byte) []byte {
	b, _ := json.Marshal(export.SignRequest{Manifest: base64.StdEncoding.EncodeToString(msg)})
	return b
}

// The service signs a canonical manifest and nothing else.
func TestHandle(t *testing.T) {
	f := &fake{}
	good, _ := manifest.Canonical(manifest.Manifest{Tenant: "t", AsOf: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
		Files: []manifest.File{{Path: "triage/triage.csv", SHA256: strings.Repeat("a", 64), Bytes: 1}}})
	out, err := handle(context.Background(), f, nil, req(t, good))
	var r export.SignResponse
	if err != nil || json.Unmarshal(out, &r) != nil || r.Alg != "ML-DSA-65" || r.Sig == "" {
		t.Fatalf("%s %v", out, err)
	}
	unordered := strings.Replace(string(good), `"format":"pqr-export-manifest/1",`, ``, 1)
	for name, body := range map[string][]byte{
		"not JSON":         []byte("{"),
		"not base64":       []byte(`{"manifest":"***"}`),
		"empty":            req(t, nil),
		"another document": req(t, []byte(`{"format":"x509-csr","subject":"CN=bank"}`)),
		"an extra field":   req(t, []byte(strings.Replace(string(good), `"tenant":"t"`, `"tenant":"t","note":"x"`, 1))),
		"not canonical":    req(t, []byte(unordered)),
		"re-indented":      req(t, []byte(strings.Replace(string(good), `,"`, `, "`, 1))),
		"an unsafe path":   req(t, []byte(strings.Replace(string(good), "triage/triage.csv", "../triage.csv", 1))),
	} {
		if _, err := handle(context.Background(), f, nil, body); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	if f.n != 1 {
		t.Errorf("signed %d times", f.n)
	}
}

// The service signs a canonical audit checkpoint under the audit context,
// with Ed25519 beside it, and refuses anything else sent as one (Stage 6).
func TestHandleCheckpoint(t *testing.T) {
	f, ed := &fake{}, &fakeEd{}
	c := auditlog.Checkpoint{Tenant: "0000000a-0000-4000-8000-000000000000", Seq: 7, Hash: strings.Repeat("ab", 32),
		SignedAt: time.Date(2027, 11, 2, 10, 0, 0, 0, time.UTC)}
	msg := auditlog.CheckpointMessage(c)
	creq := func(m []byte) []byte {
		b, _ := json.Marshal(export.SignRequest{Checkpoint: base64.StdEncoding.EncodeToString(m)})
		return b
	}
	out, err := handle(context.Background(), f, ed, creq(msg))
	var r export.CheckpointResponse
	if err != nil || json.Unmarshal(out, &r) != nil || len(r.Signatures) != 2 || r.Signatures[0].Alg != "ML-DSA-65" || r.Signatures[1].Alg != "Ed25519" {
		t.Fatalf("%s %v", out, err)
	}
	if len(f.ctx) != 1 || f.ctx[0] != sign.AuditContext {
		t.Errorf("signed under %v, not the audit context", f.ctx)
	}
	good, _ := manifest.Canonical(manifest.Manifest{Tenant: "t", AsOf: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)})
	both, _ := json.Marshal(export.SignRequest{Manifest: base64.StdEncoding.EncodeToString(good), Checkpoint: base64.StdEncoding.EncodeToString(msg)})
	for name, body := range map[string][]byte{
		"a manifest sent as a checkpoint": creq(good),
		"a checkpoint not canonical":      creq([]byte(strings.Replace(string(msg), "1:7;", "2:07;", 1))),
		"anything else":                   creq([]byte("sign me")),
		"two documents":                   both,
		"too long":                        creq([]byte(strings.Repeat("x", MaxCheckpoint+1))),
	} {
		if _, err := handle(context.Background(), f, ed, body); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	if f.n != 1 || ed.n != 1 {
		t.Errorf("signed %d and %d times", f.n, ed.n)
	}
}

// The runtime loop answers invocations on the Lambda runtime API.
func TestServe(t *testing.T) {
	good, _ := manifest.Canonical(manifest.Manifest{Tenant: "t"})
	var mu sync.Mutex
	queue := [][]byte{req(t, good), []byte("{")}
	answers := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/2018-06-01/runtime/invocation/next":
			if len(queue) == 0 {
				http.Error(w, "done", 500)
				return
			}
			w.Header().Set("Lambda-Runtime-Aws-Request-Id", "req-"+string(rune('a'+len(queue))))
			w.Write(queue[0]) //nolint:errcheck
			queue = queue[1:]
		default:
			b, _ := io.ReadAll(r.Body)
			answers[r.URL.Path] = string(b)
		}
	}))
	defer srv.Close()
	err := serve(context.Background(), srv.Client(), srv.URL, &fake{}, nil, slog.Default())
	if err == nil {
		t.Fatal("the loop ended without an error")
	}
	if !strings.Contains(answers["/2018-06-01/runtime/invocation/req-c/response"], "ML-DSA-65") ||
		!strings.Contains(answers["/2018-06-01/runtime/invocation/req-b/error"], "SigningRefused") {
		t.Errorf("%v", answers)
	}
}
