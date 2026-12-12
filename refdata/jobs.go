package refdata

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"time"

	"github.com/paymanprime/rating_pqc/pki/ccadb"
	"github.com/paymanprime/rating_pqc/pki/cdnranges"
	"github.com/paymanprime/rating_pqc/pki/rootstore"
)

// ChromeRootStore fetches the store's files from Chromium at the head of main
// through Gitiles' text export, and records the commit.
type ChromeRootStore struct {
	Base string // default https://chromium.googlesource.com/chromium/src
}

// Source implements Job.
func (ChromeRootStore) Source() string { return "chrome_root_store" }

// StoreFiles are the files the job fetches, relative to the repository root.
var StoreFiles = []string{
	"net/data/ssl/chrome_root_store/root_store.textproto",
	"net/data/ssl/chrome_root_store/root_store.certs",
	"net/data/ssl/chrome_root_store/additional.certs",
}

func (c ChromeRootStore) base() string {
	if c.Base != "" {
		return c.Base
	}
	return "https://chromium.googlesource.com/chromium/src"
}

// Fetch implements Job.
func (c ChromeRootStore) Fetch(ctx context.Context, f Fetcher) ([]File, string, error) {
	b, _, err := f.Fetch(ctx, c.base()+"/+/refs/heads/main?format=JSON")
	if err != nil {
		return nil, "", err
	}
	var head struct{ Commit string }
	if err := json.Unmarshal(bytes.TrimPrefix(b, []byte(")]}'")), &head); err != nil || len(head.Commit) != 40 {
		return nil, "", fmt.Errorf("gitiles head: %v", err)
	}
	var out []File
	for _, p := range StoreFiles {
		enc, _, err := f.Fetch(ctx, c.base()+"/+/"+head.Commit+"/"+p+"?format=TEXT")
		if err != nil {
			return nil, head.Commit, err
		}
		raw, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(enc)))
		if err != nil {
			return nil, head.Commit, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, File{p, raw})
	}
	return out, head.Commit, nil
}

// Accept implements Job.
func (c ChromeRootStore) Accept(_ context.Context, fs []File, prev json.RawMessage) (any, int, map[string]any, error) {
	var in [3][]byte
	for i, p := range StoreFiles {
		b, ok := Get(fs, p)
		if !ok {
			return nil, 0, nil, fmt.Errorf("missing %s", p)
		}
		in[i] = b
	}
	var p *rootstore.Snapshot
	if prev != nil {
		p = &rootstore.Snapshot{}
		if err := json.Unmarshal(prev, p); err != nil {
			return nil, 0, nil, err
		}
	}
	s, err := rootstore.Load(in[0], [][]byte{in[1], in[2]}, "", p)
	if err != nil {
		return nil, 0, nil, err
	}
	detail := map[string]any{"version_major": s.Version, "p256_roots": s.CountKeyClass("ecdsa-p256", true),
		"p256_additional_anchors": s.CountKeyClass("ecdsa-p256", false), "unknown_fields": s.UnknownFields}
	return s, len(s.Anchors), detail, nil
}

// CDNRanges fetches the CDN providers' published address lists.
type CDNRanges struct{}

// Source implements Job.
func (CDNRanges) Source() string { return "cdn_ranges" }

var cdnOrder = []string{"cloudflare", "cloudfront", "fastly", "google"}

// Fetch implements Job.
func (CDNRanges) Fetch(ctx context.Context, f Fetcher) ([]File, string, error) {
	var out []File
	for _, name := range cdnOrder {
		for i, u := range cdnranges.URLs[name] {
			b, _, err := f.Fetch(ctx, u)
			if err != nil {
				return nil, "", err
			}
			out = append(out, File{fmt.Sprintf("%s-%d", name, i), b})
		}
	}
	return out, "", nil
}

// Accept implements Job.
func (CDNRanges) Accept(_ context.Context, fs []File, prev json.RawMessage) (any, int, map[string]any, error) {
	parsers := map[string]func([]byte) ([]netip.Prefix, error){"cloudflare": cdnranges.ParseLines, "cloudfront": cdnranges.ParseAWS,
		"fastly": cdnranges.ParseFastly, "google": cdnranges.ParseGoogle}
	set := cdnranges.Set{}
	for _, name := range cdnOrder {
		for i := range cdnranges.URLs[name] {
			b, ok := Get(fs, fmt.Sprintf("%s-%d", name, i))
			if !ok {
				return nil, 0, nil, fmt.Errorf("missing %s", name)
			}
			ps, err := parsers[name](b)
			if err != nil {
				return nil, 0, nil, fmt.Errorf("%s: %w", name, err)
			}
			set[name] = append(set[name], ps...)
		}
	}
	var old cdnranges.Set
	if prev != nil {
		if err := json.Unmarshal(prev, &old); err != nil {
			return nil, 0, nil, err
		}
	}
	n := 0
	detail := map[string]any{}
	for k, v := range set {
		n += len(v)
		detail[k] = len(v)
	}
	return set, n, detail, cdnranges.Validate(set, old)
}

// CCADB fetches the all-certificate report (V5, falling back to V4), the PEM
// reports by decade and Chrome's TLS report, and builds the P-256 CA index
// against the Chrome Root Store copy in force.
type CCADB struct {
	Store Store // to read the Chrome Root Store's last good copy
	Now   func() time.Time
}

// Source implements Job.
func (CCADB) Source() string { return "ccadb" }

// Fetch implements Job.
func (CCADB) Fetch(ctx context.Context, f Fetcher) ([]File, string, error) {
	all, id, err := f.Fetch(ctx, ccadb.AllCertsV5URL)
	upstream := "v5 " + id
	if err != nil {
		var e2 error
		if all, id, e2 = f.Fetch(ctx, ccadb.AllCertsV4URL); e2 != nil {
			return nil, "", errors.Join(err, e2)
		}
		upstream = "v4 " + id
	}
	out := []File{{"all_certificates.csv", all}}
	for _, d := range ccadb.PEMDecades {
		b, _, err := f.Fetch(ctx, fmt.Sprintf(ccadb.PEMDecadeURL, d))
		if err != nil {
			return nil, upstream, err
		}
		out = append(out, File{fmt.Sprintf("pem_%d.csv", d), b})
	}
	b, _, err := f.Fetch(ctx, ccadb.ChromeTLSURL)
	if err != nil {
		return nil, upstream, err
	}
	return append(out, File{"chrome_tls.csv", b}), upstream, nil
}

// IndexOutput is the CCADB job's parsed output.
type IndexOutput struct {
	Rows             int           `json:"rows"`
	RootStoreSHA256  string        `json:"root_store_sha256"`
	Index            []ccadb.Entry `json:"index"`
	CrossChecks      []ccadb.Check `json:"cross_checks"`
	ParentResolution float64       `json:"parent_resolution"`
	WithoutPEM       int           `json:"without_pem"`
}

// MaxRowChange is the largest accepted change in the report's row count.
const MaxRowChange = 0.05

// Accept implements Job.
func (c CCADB) Accept(ctx context.Context, fs []File, prev json.RawMessage) (any, int, map[string]any, error) {
	all, _ := Get(fs, "all_certificates.csv")
	recs, err := ccadb.ParseAllCerts(all)
	if err != nil {
		return nil, 0, nil, err
	}
	detail := map[string]any{}
	res := ccadb.ParentResolution(recs)
	detail["parent_resolution"] = res
	if res < ccadb.MinParentResolution {
		return nil, len(recs), detail, fmt.Errorf("parent fingerprints resolve for %.3f%% of intermediates, below 99.9%%", 100*res)
	}
	if prev != nil {
		var p IndexOutput
		if err := json.Unmarshal(prev, &p); err == nil && p.Rows > 0 {
			if d := math.Abs(float64(len(recs)-p.Rows)) / float64(p.Rows); d >= MaxRowChange {
				return nil, len(recs), detail, fmt.Errorf("row count moved from %d to %d", p.Rows, len(recs))
			}
		}
	}
	merged := map[string]*x509.Certificate{}
	for _, d := range ccadb.PEMDecades {
		b, ok := Get(fs, fmt.Sprintf("pem_%d.csv", d))
		if !ok {
			return nil, 0, nil, fmt.Errorf("missing PEM report %d", d)
		}
		m, err := ccadb.ParsePEMReport(b)
		if err != nil {
			return nil, 0, nil, err
		}
		for k, v := range m {
			merged[k] = v
		}
	}
	chromeCSV, _ := Get(fs, "chrome_tls.csv")
	report, err := ccadb.ParseFingerprintReport(chromeCSV)
	if err != nil {
		return nil, 0, nil, err
	}
	if c.Store == nil {
		return nil, 0, nil, errors.New("no store to read the Chrome Root Store from")
	}
	rsRaw, rsGood, err := LastGoodParsed(ctx, c.Store, ChromeRootStore{}.Source())
	if err != nil || rsRaw == nil {
		return nil, 0, nil, fmt.Errorf("the CCADB index needs an accepted Chrome Root Store copy first (%v)", err)
	}
	var rs rootstore.Snapshot
	if err := json.Unmarshal(rsRaw, &rs); err != nil {
		return nil, 0, nil, err
	}
	roots, anchors := map[string]bool{}, map[string]bool{}
	for _, a := range rs.Anchors {
		anchors[a.SHA256] = true
		if !a.Additional {
			roots[a.SHA256] = true
		}
	}
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	idx, noPEM := ccadb.Build(recs, merged, anchors, now)
	checks := ccadb.CrossCheck(idx, roots, anchors, report, rs.CountKeyClass("ecdsa-p256", true), ccadb.GoldenExamples())
	failed := 0
	for _, ch := range checks {
		if !ch.Pass {
			failed++
		}
	}
	detail["cross_checks_failed"] = failed
	detail["index_rows"] = len(idx)
	detail["without_pem"] = len(noPEM)
	out := IndexOutput{Rows: len(recs), RootStoreSHA256: rsGood.RawSHA256, Index: idx, CrossChecks: checks, ParentResolution: res, WithoutPEM: len(noPEM)}
	return out, len(recs), detail, nil
}
