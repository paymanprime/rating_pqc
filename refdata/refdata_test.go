package refdata

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/pki/ccadb"
	"github.com/paymanprime/rating_pqc/pki/cdnranges"
)

const commit = "0123456789abcdef0123456789abcdef01234567"

type fakeFetcher struct {
	mu    sync.Mutex
	pages map[string][]byte
	fail  map[string]bool
}

func (f *fakeFetcher) Fetch(_ context.Context, url string) ([]byte, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail[url] {
		return nil, "", errors.New("HTTP 401")
	}
	b, ok := f.pages[url]
	if !ok {
		return nil, "", fmt.Errorf("no page %s", url)
	}
	return b, `"etag"`, nil
}

type metrics struct{ names []string }

func (m *metrics) PutMetrics(_ context.Context, _ string, ms []awsapi.Metric) error {
	for _, x := range ms {
		m.names = append(m.names, x.Name+":"+x.Dimensions["Source"])
	}
	return nil
}

func storeFixture(t *testing.T) *fakeFetcher {
	f := &fakeFetcher{pages: map[string][]byte{}, fail: map[string]bool{}}
	base := "https://gitiles.test/src"
	f.pages[base+"/+/refs/heads/main?format=JSON"] = []byte(")]}'\n{\"commit\": \"" + commit + "\"}")
	for _, p := range StoreFiles {
		name := p[strings.LastIndex(p, "/")+1:]
		b, err := os.ReadFile("../pki/rootstore/testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		f.pages[base+"/+/"+commit+"/"+p+"?format=TEXT"] = []byte(base64.StdEncoding.EncodeToString(b))
	}
	f.pages[cdnranges.URLs["cloudflare"][0]] = []byte("173.245.48.0/20\n103.21.244.0/22\n")
	f.pages[cdnranges.URLs["cloudflare"][1]] = []byte("2400:cb00::/32\n")
	f.pages[cdnranges.URLs["cloudfront"][0]] = []byte(`{"prefixes":[{"ip_prefix":"13.32.0.0/15","service":"CLOUDFRONT"}],"ipv6_prefixes":[]}`)
	f.pages[cdnranges.URLs["fastly"][0]] = []byte(`{"addresses":["151.101.0.0/16"],"ipv6_addresses":[]}`)
	f.pages[cdnranges.URLs["google"][0]] = []byte(`{"prefixes":[{"ipv4Prefix":"8.8.4.0/24"}]}`)
	return f
}

func TestRunKeepsLastGood(t *testing.T) {
	ctx := context.Background()
	store := DirStore{t.TempDir()}
	f := storeFixture(t)
	m := &metrics{}
	r := &Runner{Store: store, Fetch: f, Metrics: m}
	job := ChromeRootStore{Base: "https://gitiles.test/src"}

	snap, err := r.Run(ctx, job)
	if err != nil || snap.Status != StatusOK || snap.UpstreamID != commit || snap.RowCount < 50 {
		t.Fatalf("first run: %v %+v", err, snap)
	}
	if snap.Detail["p256_roots"] != 3 {
		t.Errorf("P-256 roots %v", snap.Detail["p256_roots"])
	}
	// A-17: the snapshot is reproducible from its stored bytes and hash.
	if err := Reproduce(ctx, store, job, snap.RawSHA256); err != nil {
		t.Fatalf("reproduce: %v", err)
	}
	good := snap.RawSHA256

	// The source fails: fetch_failed, last good unchanged, no GoodRun metric.
	f.fail["https://gitiles.test/src/+/refs/heads/main?format=JSON"] = true
	snap, err = r.Run(ctx, job)
	if err == nil || snap.Status != StatusFetchFailed {
		t.Fatalf("fetch failure: %v %+v", err, snap)
	}
	delete(f.fail, "https://gitiles.test/src/+/refs/heads/main?format=JSON")

	// The certificates go missing upstream: invariant_failed, last good unchanged.
	key := "https://gitiles.test/src/+/" + commit + "/" + StoreFiles[2] + "?format=TEXT"
	saved := f.pages[key]
	f.pages[key] = []byte(base64.StdEncoding.EncodeToString([]byte("")))
	snap, err = r.Run(ctx, job)
	if err == nil || snap.Status != StatusInvariantFailed {
		t.Fatalf("invariant: %v %+v", err, snap)
	}
	f.pages[key] = saved
	if _, lg, _ := LastGoodParsed(ctx, store, job.Source()); lg == nil || lg.RawSHA256 != good {
		t.Fatal("last good copy replaced after a failure")
	}
	if got := strings.Join(m.names, " "); strings.Count(got, " GoodRun:chrome_root_store") != 1 || strings.Count(got, "RunCompleted") != 3 || strings.Count(got, "HoursSinceGoodRun") != 3 {
		t.Errorf("metrics %s", got)
	}

	// CDN ranges, then a change of more than 20% is refused.
	if snap, err := r.Run(ctx, CDNRanges{}); err != nil || snap.RowCount != 6 {
		t.Fatalf("cdn: %v %+v", err, snap)
	}
	f.pages[cdnranges.URLs["cloudflare"][0]] = []byte("173.245.48.0/20\n")
	if _, err := r.Run(ctx, CDNRanges{}); err == nil || !strings.Contains(err.Error(), "moved") {
		t.Fatalf("cdn change: %v", err)
	}
}

func TestCCADBNeedsRootStore(t *testing.T) {
	ctx := context.Background()
	store := DirStore{t.TempDir()}
	f := storeFixture(t)
	f.pages[ccadb.AllCertsV5URL] = []byte("CA Owner,Certificate Name,Certificate Record Type,Revocation Status,SHA-256 Fingerprint,Parent SHA-256 Fingerprint,Valid To (GMT)\n")
	f.fail[ccadb.AllCertsV5URL] = true // V5 down: V4 is used
	f.pages[ccadb.AllCertsV4URL] = f.pages[ccadb.AllCertsV5URL]
	for _, d := range ccadb.PEMDecades {
		f.pages[fmt.Sprintf(ccadb.PEMDecadeURL, d)] = []byte("SHA-256 Fingerprint,X.509 Certificate (PEM)\n")
	}
	f.pages[ccadb.ChromeTLSURL] = []byte("Certificate Name,SHA-256 Fingerprint\n")
	r := &Runner{Store: store, Fetch: f, Now: func() time.Time { return time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC) }}
	job := CCADB{Store: store}
	if _, err := r.Run(ctx, job); err == nil || !strings.Contains(err.Error(), "Chrome Root Store copy first") {
		t.Fatalf("without root store: %v", err)
	}
	if _, err := r.Run(ctx, ChromeRootStore{Base: "https://gitiles.test/src"}); err != nil {
		t.Fatal(err)
	}
	snap, err := r.Run(ctx, job)
	if err != nil || snap.Status != StatusOK || !strings.HasPrefix(snap.UpstreamID, "v4") {
		t.Fatalf("ccadb: %v %+v", err, snap)
	}
	// With empty reports the cross-checks fail, and say so, without failing the job.
	if snap.Detail["cross_checks_failed"].(int) == 0 {
		t.Error("cross-checks should fail on empty reports")
	}
	b, _ := store.Get(ctx, ParsedKey("ccadb", snap.RawSHA256))
	var out IndexOutput
	if err := json.Unmarshal(b, &out); err != nil || out.RootStoreSHA256 == "" {
		t.Fatalf("parsed output %v", err)
	}
}

func TestBundleRoundTrip(t *testing.T) {
	fs := []File{{"a", []byte("x\ny")}, {"b", nil}, {"c d", []byte{0, 1, 2}}}
	got, err := DecodeBundle(EncodeBundle(fs))
	if err != nil || len(got) != 3 || !bytes.Equal(got[0].Data, fs[0].Data) || got[2].Name != "c d" {
		t.Fatalf("%v %+v", err, got)
	}
	for _, bad := range []string{"", "pqr-refdata-bundle/1\na 5\nxy", "pqr-refdata-bundle/1\na -1\n"} {
		if _, err := DecodeBundle([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
