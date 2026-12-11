// Package refdata runs the daily reference-data jobs. Each job fetches its
// sources, stores the raw bytes under their own SHA-256 so any past input can be
// reproduced exactly, checks invariants against the last good copy, and only
// then replaces it. On any failure the last good copy stays in force. A
// successful run publishes a metric; an alarm fires after 48 hours without one.
package refdata

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
)

// File is one fetched input.
type File struct {
	Name string
	Data []byte
}

const bundleMagic = "pqr-refdata-bundle/1\n"

// EncodeBundle packs a job's inputs into one deterministic byte string, the
// thing whose SHA-256 names the snapshot.
func EncodeBundle(fs []File) []byte {
	var b bytes.Buffer
	b.WriteString(bundleMagic)
	for _, f := range fs {
		fmt.Fprintf(&b, "%s %d\n", f.Name, len(f.Data))
		b.Write(f.Data)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// DecodeBundle reverses EncodeBundle.
func DecodeBundle(b []byte) ([]File, error) {
	if !bytes.HasPrefix(b, []byte(bundleMagic)) {
		return nil, errors.New("refdata: not a bundle")
	}
	b = b[len(bundleMagic):]
	var out []File
	for len(b) > 0 {
		nl := bytes.IndexByte(b, '\n')
		if nl < 0 {
			return nil, errors.New("refdata: bundle header")
		}
		hdr := string(b[:nl])
		sp := strings.LastIndexByte(hdr, ' ')
		if sp < 0 {
			return nil, errors.New("refdata: bundle entry")
		}
		name, size := hdr[:sp], hdr[sp+1:]
		n, err := strconv.Atoi(size)
		if err != nil || n < 0 || nl+1+n+1 > len(b) || b[nl+1+n] != '\n' {
			return nil, errors.New("refdata: bundle entry")
		}
		out = append(out, File{name, b[nl+1 : nl+1+n]})
		b = b[nl+1+n+1:]
	}
	return out, nil
}

// File returns the named input.
func Get(fs []File, name string) ([]byte, bool) {
	for _, f := range fs {
		if f.Name == name {
			return f.Data, true
		}
	}
	return nil, false
}

// Store holds raw bundles, parsed outputs and snapshot records.
type Store interface {
	Get(ctx context.Context, key string) ([]byte, error) // wraps awsapi.ErrNotFound when missing
	Put(ctx context.Context, key, contentType string, b []byte) error
}

// DirStore is a Store on the local file system, for development.
type DirStore struct{ Dir string }

// Get implements Store.
func (d DirStore) Get(_ context.Context, key string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(d.Dir, filepath.FromSlash(key)))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", awsapi.ErrNotFound, key)
	}
	return b, err
}

// Put implements Store.
func (d DirStore) Put(_ context.Context, key, _ string, b []byte) error {
	p := filepath.Join(d.Dir, filepath.FromSlash(key))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o644)
}

// Fetcher downloads a URL and returns the body and an upstream identifier
// (ETag or Last-Modified) when the server gives one.
type Fetcher interface {
	Fetch(ctx context.Context, url string) ([]byte, string, error)
}

// HTTPFetcher fetches over HTTPS with a user agent that names us.
type HTTPFetcher struct {
	Client    *http.Client
	UserAgent string
	MaxBytes  int64
}

// Fetch implements Fetcher.
func (h HTTPFetcher) Fetch(ctx context.Context, url string) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", h.UserAgent)
	c := h.Client
	if c == nil {
		c = &http.Client{Timeout: 2 * time.Minute}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	max := h.MaxBytes
	if max == 0 {
		max = 512 << 20
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, "", err
	}
	if int64(len(b)) > max {
		return nil, "", fmt.Errorf("%s: larger than %d bytes", url, max)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	id := resp.Header.Get("ETag")
	if id == "" {
		id = resp.Header.Get("Last-Modified")
	}
	return b, id, nil
}

// Job is one reference-data source.
type Job interface {
	Source() string
	Fetch(ctx context.Context, f Fetcher) (files []File, upstreamID string, err error)
	// Accept parses the inputs and checks invariants against the previous
	// accepted output (nil on the first run).
	Accept(ctx context.Context, files []File, prev json.RawMessage) (parsed any, rows int, detail map[string]any, err error)
}

// Snapshot statuses, as in the refdata_snapshot table.
const (
	StatusOK              = "ok"
	StatusInvariantFailed = "invariant_failed"
	StatusFetchFailed     = "fetch_failed"
)

// Snapshot is one run's record (a row of refdata_snapshot).
type Snapshot struct {
	Source     string         `json:"source"`
	FetchedAt  time.Time      `json:"fetched_at"`
	UpstreamID string         `json:"upstream_id,omitempty"`
	RawSHA256  string         `json:"raw_sha256,omitempty"`
	RowCount   int            `json:"row_count"`
	Status     string         `json:"status"`
	Detail     map[string]any `json:"detail"`
}

// LastGood points at the accepted copy in force.
type LastGood struct {
	RawSHA256  string    `json:"raw_sha256"`
	UpstreamID string    `json:"upstream_id"`
	FetchedAt  time.Time `json:"fetched_at"`
}

// Keys in the reference-data bucket.
func RawKey(source, sha string) string    { return "refdata/" + source + "/" + sha }
func ParsedKey(source, sha string) string { return "refdata/" + source + "/" + sha + ".parsed.json" }
func lastGoodKey(source string) string    { return "refdata/" + source + "/last-good.json" }

// LastGoodParsed returns the parsed output in force for a source, or nil.
func LastGoodParsed(ctx context.Context, s Store, source string) (json.RawMessage, *LastGood, error) {
	b, err := s.Get(ctx, lastGoodKey(source))
	if errors.Is(err, awsapi.ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var lg LastGood
	if err := json.Unmarshal(b, &lg); err != nil {
		return nil, nil, err
	}
	p, err := s.Get(ctx, ParsedKey(source, lg.RawSHA256))
	return p, &lg, err
}

// Metrics publishes data points.
type Metrics interface {
	PutMetrics(ctx context.Context, namespace string, ms []awsapi.Metric) error
}

// Namespace for reference-data metrics.
const Namespace = "PQR/Refdata"

// Runner runs jobs.
type Runner struct {
	Store   Store
	Fetch   Fetcher
	Metrics Metrics
	Log     *slog.Logger
	Now     func() time.Time
}

// Run runs one job and returns its snapshot record. A non-nil error means the
// last good copy stays in force.
func (r *Runner) Run(ctx context.Context, j Job) (*Snapshot, error) {
	now := time.Now().UTC()
	if r.Now != nil {
		now = r.Now().UTC()
	}
	log := r.Log
	if log == nil {
		log = slog.Default()
	}
	snap := &Snapshot{Source: j.Source(), FetchedAt: now, Detail: map[string]any{}}
	finish := func(status string, err error) (*Snapshot, error) {
		snap.Status = status
		if err != nil {
			snap.Detail["error"] = err.Error()
		}
		b, _ := json.MarshalIndent(snap, "", "  ")
		key := fmt.Sprintf("refdata/%s/snapshots/%s-%s.json", snap.Source, now.Format("20060102T150405Z"), status)
		if perr := r.Store.Put(ctx, key, "application/json", b); perr != nil && err == nil {
			err = perr
		}
		if r.Metrics != nil {
			ms := []awsapi.Metric{{Name: "RunCompleted", Value: 1, Unit: "Count", Dimensions: map[string]string{"Source": snap.Source}}}
			if status == StatusOK && err == nil {
				ms = append(ms, awsapi.Metric{Name: "GoodRun", Value: 1, Unit: "Count", Dimensions: map[string]string{"Source": snap.Source}})
			}
			hours := 0.0
			if status != StatusOK || err != nil {
				hours = 10000 // never had a good run
				if _, lg, lerr := LastGoodParsed(ctx, r.Store, snap.Source); lerr == nil && lg != nil {
					hours = now.Sub(lg.FetchedAt).Hours()
				}
			}
			ms = append(ms, awsapi.Metric{Name: "HoursSinceGoodRun", Value: hours, Unit: "None", Dimensions: map[string]string{"Source": snap.Source}})
			if cc, ok := snap.Detail["cross_checks_failed"].(int); ok {
				ms = append(ms, awsapi.Metric{Name: "CrossChecksFailed", Value: float64(cc), Unit: "Count", Dimensions: map[string]string{"Source": snap.Source}})
			}
			if merr := r.Metrics.PutMetrics(ctx, Namespace, ms); merr != nil {
				log.Error("metrics", "err", merr)
			}
		}
		log.Info("refdata run", "source", snap.Source, "status", status, "rows", snap.RowCount, "sha256", snap.RawSHA256, "err", err)
		return snap, err
	}
	files, upstream, err := j.Fetch(ctx, r.Fetch)
	snap.UpstreamID = upstream
	if err != nil {
		return finish(StatusFetchFailed, err)
	}
	raw := EncodeBundle(files)
	snap.RawSHA256 = awsapi.HexSHA256(raw)
	if err := r.Store.Put(ctx, RawKey(snap.Source, snap.RawSHA256), "application/octet-stream", raw); err != nil {
		return finish(StatusFetchFailed, err)
	}
	prev, _, err := LastGoodParsed(ctx, r.Store, snap.Source)
	if err != nil {
		return finish(StatusInvariantFailed, fmt.Errorf("reading last good copy: %w", err))
	}
	parsed, rows, detail, err := j.Accept(ctx, files, prev)
	snap.RowCount = rows
	for k, v := range detail {
		snap.Detail[k] = v
	}
	if err != nil {
		return finish(StatusInvariantFailed, err)
	}
	pb, err := json.Marshal(parsed)
	if err != nil {
		return finish(StatusInvariantFailed, err)
	}
	if err := r.Store.Put(ctx, ParsedKey(snap.Source, snap.RawSHA256), "application/json", pb); err != nil {
		return finish(StatusInvariantFailed, err)
	}
	lg, _ := json.Marshal(LastGood{RawSHA256: snap.RawSHA256, UpstreamID: upstream, FetchedAt: now})
	if err := r.Store.Put(ctx, lastGoodKey(snap.Source), "application/json", lg); err != nil {
		return finish(StatusInvariantFailed, err)
	}
	return finish(StatusOK, nil)
}

// Reproduce re-derives a snapshot from its stored raw bytes: the bytes must
// hash to their name, and parsing them again (without the previous copy) must
// give the stored parsed output.
func Reproduce(ctx context.Context, s Store, j Job, sha string) error {
	raw, err := s.Get(ctx, RawKey(j.Source(), sha))
	if err != nil {
		return err
	}
	if got := awsapi.HexSHA256(raw); got != sha {
		return fmt.Errorf("raw bytes hash to %s, not %s", got, sha)
	}
	files, err := DecodeBundle(raw)
	if err != nil {
		return err
	}
	parsed, _, _, err := j.Accept(ctx, files, nil)
	if err != nil {
		return err
	}
	pb, _ := json.Marshal(parsed)
	stored, err := s.Get(ctx, ParsedKey(j.Source(), sha))
	if err != nil {
		return err
	}
	if !bytes.Equal(pb, stored) {
		return errors.New("re-parsed output differs from the stored output")
	}
	return nil
}
