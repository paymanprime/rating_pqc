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

	"github.com/paymanprime/rating_pqc/export"
	"github.com/paymanprime/rating_pqc/export/manifest"
)

type fake struct{ n int }

func (f *fake) SignManifest(_ context.Context, msg []byte) (manifest.Signature, error) {
	f.n++
	return manifest.Signature{Alg: "ML-DSA-65", KeyID: "pqr-export-2027:0123456789abcdef", Sig: []byte("sig:" + string(msg[:8]))}, nil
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
	out, err := handle(context.Background(), f, req(t, good))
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
		if _, err := handle(context.Background(), f, body); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	if f.n != 1 {
		t.Errorf("signed %d times", f.n)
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
	err := serve(context.Background(), srv.Client(), srv.URL, &fake{}, slog.Default())
	if err == nil {
		t.Fatal("the loop ended without an error")
	}
	if !strings.Contains(answers["/2018-06-01/runtime/invocation/req-c/response"], "ML-DSA-65") ||
		!strings.Contains(answers["/2018-06-01/runtime/invocation/req-b/error"], "SigningRefused") {
		t.Errorf("%v", answers)
	}
}
