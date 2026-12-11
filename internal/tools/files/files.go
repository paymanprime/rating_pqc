// Package files reads and writes the admin tools' files where a one-off ECS
// task can reach them. A name is one of:
//
//   - "-": standard input or output.
//   - "s3:KEY": the results bucket (PQR_RESULTS_BUCKET), under
//     results-shadow/admin/ only: the panel's and V1(b)'s working files,
//     which no report reads.
//   - "https://...": read only. Downloaded, a .zip unpacked (one file), and
//     its SHA-256 logged so the run can be repeated.
//   - "data:CONTENT": read only. The content itself, for a short JSON list
//     (C's bins or explanations) passed in a task's command.
//   - Anything else: a local path (local runs and tests).
package files

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
)

// Prefix is where the admin tools may keep files in the results bucket.
const Prefix = "results-shadow/admin/"

// MaxDownload bounds a download: the Tranco list is about 10 MB unpacked.
const MaxDownload = 64 << 20

// Store is the part of the S3 client the helpers use.
type Store interface {
	GetObject(ctx context.Context, bucket, key string) ([]byte, error)
	PutObject(ctx context.Context, bucket, key, contentType string, body []byte) error
}

// FS resolves names. The zero value uses the environment.
type FS struct {
	Store  Store
	Bucket string
	HTTP   *http.Client
	Stdin  io.Reader
	Stdout io.Writer
	Log    func(format string, args ...any)
}

// Default is the FS the commands use.
var Default = &FS{}

func (f *FS) store() (Store, string, error) {
	if f.Store != nil {
		return f.Store, f.Bucket, nil
	}
	b := strings.TrimSpace(os.Getenv("PQR_RESULTS_BUCKET"))
	if b == "" {
		return nil, "", errors.New("files: PQR_RESULTS_BUCKET is not set")
	}
	return awsapi.NewClient(strings.TrimSpace(os.Getenv("AWS_REGION"))), b, nil
}

func (f *FS) logf(format string, args ...any) {
	if f.Log != nil {
		f.Log(format, args...)
		return
	}
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}

func s3Key(name string) (string, error) {
	k := strings.TrimPrefix(name, "s3:")
	if !strings.HasPrefix(k, Prefix) || strings.Contains(k, "..") {
		return "", fmt.Errorf("files: %q: bucket files live under %s", name, Prefix)
	}
	return k, nil
}

// Read returns a file's contents.
func (f *FS) Read(ctx context.Context, name string) ([]byte, error) {
	switch {
	case name == "":
		return nil, errors.New("files: no file named")
	case name == "-":
		in := f.Stdin
		if in == nil {
			in = os.Stdin
		}
		return io.ReadAll(io.LimitReader(in, MaxDownload))
	case strings.HasPrefix(name, "s3:"):
		k, err := s3Key(name)
		if err != nil {
			return nil, err
		}
		st, bucket, err := f.store()
		if err != nil {
			return nil, err
		}
		return st.GetObject(ctx, bucket, k)
	case strings.HasPrefix(name, "data:"):
		return []byte(strings.TrimPrefix(name, "data:")), nil
	case strings.HasPrefix(name, "https://"):
		return f.download(ctx, name)
	case strings.HasPrefix(name, "http://"):
		return nil, fmt.Errorf("files: %q: only https downloads", name)
	}
	return os.ReadFile(name)
}

func (f *FS) download(ctx context.Context, url string) ([]byte, error) {
	c := f.HTTP
	if c == nil {
		c = &http.Client{Timeout: 5 * time.Minute}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("files: %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxDownload+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxDownload {
		return nil, fmt.Errorf("files: %s is larger than %d bytes", url, MaxDownload)
	}
	sum := sha256.Sum256(b)
	f.logf("downloaded %s: %d bytes, SHA-256 %s", url, len(b), hex.EncodeToString(sum[:]))
	if !strings.HasSuffix(strings.ToLower(strings.SplitN(url, "?", 2)[0]), ".zip") {
		return b, nil
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, fmt.Errorf("files: %s: %w", url, err)
	}
	if len(z.File) != 1 {
		return nil, fmt.Errorf("files: %s holds %d files, want one", url, len(z.File))
	}
	rc, err := z.File[0].Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	out, err := io.ReadAll(io.LimitReader(rc, MaxDownload+1))
	if err != nil {
		return nil, err
	}
	if len(out) > MaxDownload {
		return nil, fmt.Errorf("files: %s unpacks to more than %d bytes", url, MaxDownload)
	}
	return out, nil
}

// Write stores a file. An empty name or "-" writes to standard output.
func (f *FS) Write(ctx context.Context, name, contentType string, b []byte) error {
	switch {
	case name == "" || name == "-":
		out := f.Stdout
		if out == nil {
			out = os.Stdout
		}
		_, err := out.Write(b)
		return err
	case strings.HasPrefix(name, "s3:"):
		k, err := s3Key(name)
		if err != nil {
			return err
		}
		st, bucket, err := f.store()
		if err != nil {
			return err
		}
		return st.PutObject(ctx, bucket, k, contentType, b)
	case strings.Contains(name, "://") || strings.HasPrefix(name, "data:"):
		return fmt.Errorf("files: cannot write to %q", name)
	}
	return os.WriteFile(name, b, 0o644)
}

// ReadJSON reads a JSON file into v.
func (f *FS) ReadJSON(ctx context.Context, name string, v any) error {
	b, err := f.Read(ctx, name)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("files: %s: %w", name, err)
	}
	return nil
}

// WriteJSON writes v as indented JSON.
func (f *FS) WriteJSON(ctx context.Context, name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return f.Write(ctx, name, "application/json", append(b, '\n'))
}
