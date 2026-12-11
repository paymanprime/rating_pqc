package ctsearch

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"
)

// fakeAPI serves pages of issuances for example.com and its subdomains.
type fakeAPI struct {
	mu        sync.Mutex
	calls     []string
	issuances int // per domain
	perPage   int
	rateOnce  bool
	fail500   int
	timeout   map[string]bool // whole-domain queries that time out
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer k" {
		w.WriteHeader(401)
		w.Write([]byte(`{"code":"unauthorized","message":"bad key"}`))
		return
	}
	q := r.URL.Query()
	f.calls = append(f.calls, r.URL.RawQuery)
	if f.rateOnce {
		f.rateOnce = false
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(429)
		w.Write([]byte(`{"code":"rate_limited","message":"slow down"}`))
		return
	}
	if f.fail500 > 0 {
		f.fail500--
		w.WriteHeader(502)
		return
	}
	if q.Get("include_subdomains") == "true" && f.timeout[q.Get("domain")] {
		w.WriteHeader(503)
		w.Write([]byte(`{"code":"timeout","message":"query took too long"}`))
		return
	}
	if len(q["expand"]) != 3 {
		w.WriteHeader(400)
		return
	}
	start := 0
	if a := q.Get("after"); a != "" {
		start, _ = strconv.Atoi(a)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	var out []Issuance
	for i := start + 1; i <= f.issuances && len(out) < f.perPage; i++ {
		out = append(out, Issuance{ID: strconv.Itoa(i), DNSNames: []string{fmt.Sprintf("h%d.%s", i, q.Get("domain"))},
			Issuer: Issuer{FriendlyName: "Test CA", PubkeyDER: der}})
	}
	if out == nil {
		out = []Issuance{}
	}
	json.NewEncoder(w).Encode(out)
}

func client(t *testing.T, f *fakeAPI) (*Client, *[]time.Duration) {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	var slept []time.Duration
	c := &Client{BaseURL: srv.URL, APIKey: "k", HTTP: srv.Client(),
		Sleep: func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }}
	return c, &slept
}

func TestPaginationAndCache(t *testing.T) {
	f := &fakeAPI{issuances: 25, perPage: 10}
	c, _ := client(t, f)
	r, err := c.Domain(context.Background(), "Example.COM.", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Pages of 10, 10, 5 and the empty page that ends the walk.
	if len(r.Issuances) != 25 || r.Pages != 4 || r.Truncated || r.FromCache {
		t.Fatalf("%+v", r)
	}
	if r.Issuances[0].Issuer.KeyClass != "ecdsa-p256" {
		t.Errorf("issuer key class %q", r.Issuances[0].Issuer.KeyClass)
	}
	r2, _ := c.Domain(context.Background(), "example.com", nil)
	if !r2.FromCache || len(f.calls) != 4 {
		t.Errorf("cache: %v calls", len(f.calls))
	}
	// The page cap stops a large domain and says so.
	c.MaxPages = 2
	c.cache = nil
	r3, _ := c.Domain(context.Background(), "example.com", nil)
	if !r3.Truncated || r3.Pages != 2 {
		t.Errorf("cap %+v", r3)
	}
}

func TestErrors(t *testing.T) {
	f := &fakeAPI{issuances: 3, perPage: 10, rateOnce: true, fail500: 2, timeout: map[string]bool{"big.example": true}}
	c, slept := client(t, f)
	r, err := c.Domain(context.Background(), "example.com", nil)
	if err != nil || len(r.Issuances) != 3 {
		t.Fatalf("retries: %v", err)
	}
	if len(*slept) != 3 || (*slept)[0] != 2*time.Second {
		t.Errorf("waits %v", *slept)
	}
	// A whole-domain timeout falls back to the typed names, the apex and www.
	r, err = c.Domain(context.Background(), "big.example", []string{"login.big.example"})
	if err != nil || !r.FellBack || len(r.Issuances) != 3 {
		t.Fatalf("fallback: %v %+v", err, r)
	}
	// Other errors are returned.
	c.APIKey = "wrong"
	c.cache = nil
	if _, err := c.Host(context.Background(), "x.example"); err == nil {
		t.Fatal("unauthorised accepted")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := NewLimiter(Plans["medium"], func() time.Time { return now })
	// Ten a second: the eleventh query must wait.
	for i := 0; i < 10; i++ {
		if d := l.Reserve(false); d != 0 {
			t.Fatalf("query %d waited %v", i, d)
		}
	}
	if d := l.Reserve(false); d <= 0 || d > time.Second {
		t.Fatalf("eleventh wait %v", d)
	}
	// 100 whole-domain queries an hour: after 100 in ten seconds, the next waits about 26 s.
	l = NewLimiter(Plans["medium"], func() time.Time { return now })
	for i := 0; i < 100; i++ {
		now = now.Add(100 * time.Millisecond) // ten a second: within the per-second and per-minute limits
		if d := l.Reserve(true); d != 0 {
			t.Fatalf("domain query %d waited %v", i, d)
		}
	}
	if d := l.Reserve(true); d < 20*time.Second {
		t.Fatalf("hourly bucket did not hold: %v", d)
	}
	if d := l.Reserve(false); d != 0 {
		t.Fatalf("single-host queries have their own hourly bucket: %v", d)
	}
}

// FuzzParseIssuances: the certificate-search answer is untrusted; parsing it
// never panics.
func FuzzParseIssuances(f *testing.F) {
	f.Add([]byte(`[{"id":"1","dns_names":["a.example.com"],"issuer":{"pubkey_der":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"},"not_before":"2026-01-01T00:00:00Z"}]`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		is, err := ParseIssuances(b)
		if err == nil {
			for _, i := range is {
				_ = i.Issuer.KeyClass
			}
		}
	})
}
