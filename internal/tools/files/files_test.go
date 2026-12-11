package files

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
)

type mem map[string][]byte

func (m mem) GetObject(_ context.Context, b, k string) ([]byte, error) {
	v, ok := m[b+"/"+k]
	if !ok {
		return nil, awsapi.ErrNotFound
	}
	return v, nil
}

func (m mem) PutObject(_ context.Context, b, k, _ string, body []byte) error {
	m[b+"/"+k] = body
	return nil
}

func TestNames(t *testing.T) {
	ctx := context.Background()
	m := mem{}
	var out bytes.Buffer
	f := &FS{Store: m, Bucket: "results", Stdin: strings.NewReader("in"), Stdout: &out, Log: t.Logf}

	if err := f.WriteJSON(ctx, "s3:results-shadow/admin/r1/run.json", map[string]int{"a": 1}); err != nil {
		t.Fatal(err)
	}
	var got map[string]int
	if err := f.ReadJSON(ctx, "s3:results-shadow/admin/r1/run.json", &got); err != nil || got["a"] != 1 {
		t.Fatalf("round trip: %v %v", got, err)
	}
	for _, bad := range []string{"s3:results/groups/x", "s3:records/free/x", "s3:results-shadow/admin/../../records/x", "s3:results-shadow/v1b/x"} {
		if err := f.Write(ctx, bad, "", []byte("x")); err == nil {
			t.Errorf("write to %s allowed", bad)
		}
		if _, err := f.Read(ctx, bad); err == nil {
			t.Errorf("read of %s allowed", bad)
		}
	}
	if b, err := f.Read(ctx, "-"); err != nil || string(b) != "in" {
		t.Fatalf("stdin: %q %v", b, err)
	}
	if err := f.Write(ctx, "-", "", []byte("out")); err != nil || out.String() != "out" {
		t.Fatalf("stdout: %q %v", out.String(), err)
	}
	if _, err := f.Read(ctx, "http://example.com/x"); err == nil {
		t.Error("plain http allowed")
	}
	if err := f.Write(ctx, "https://example.com/x", "", nil); err == nil {
		t.Error("write to a URL allowed")
	}
	var bins []map[string]string
	if err := f.ReadJSON(ctx, `data:[{"host":"a.example","bin":"E1"}]`, &bins); err != nil || bins[0]["bin"] != "E1" {
		t.Fatalf("data: %v %v", bins, err)
	}
	if err := f.Write(ctx, "data:x", "", nil); err == nil {
		t.Error("write to data: allowed")
	}
	p := filepath.Join(t.TempDir(), "local.txt")
	if err := f.Write(ctx, p, "", []byte("local")); err != nil {
		t.Fatal(err)
	}
	if b, err := f.Read(ctx, p); err != nil || string(b) != "local" {
		t.Fatalf("local: %q %v", b, err)
	}
}

func TestDownload(t *testing.T) {
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, _ := zw.Create("top-1m.csv")
	w.Write([]byte("1,google.com\n2,example.org\n"))
	zw.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/top-1m.csv.zip":
			w.Write(zbuf.Bytes())
		case "/plain.csv":
			w.Write([]byte("1,a.example\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	var logged []string
	f := &FS{HTTP: srv.Client(), Log: func(format string, args ...any) { logged = append(logged, format) }}
	ctx := context.Background()
	b, err := f.Read(ctx, srv.URL+"/top-1m.csv.zip")
	if err != nil || !strings.HasPrefix(string(b), "1,google.com\n") || len(logged) != 1 {
		t.Fatalf("zip: %q %v %v", b, err, logged)
	}
	if b, err := f.Read(ctx, srv.URL+"/plain.csv"); err != nil || string(b) != "1,a.example\n" {
		t.Fatalf("plain: %q %v", b, err)
	}
	if _, err := f.Read(ctx, srv.URL+"/missing"); err == nil {
		t.Error("404 accepted")
	}
}
