// Package ctsearch is a client for SSLMate's Cert Spotter certificate-search
// API (v1 issuances). Stage 1 discovers a supplier's public hosts with it.
//
// The client limits itself with token buckets for every published limit, so
// the provider's limiter never has to say no; it asks for dns_names, issuer and
// issuer.pubkey_der, so the issuing CA's key type is known before any probe
// runs; and it caches each query's result for 24 hours.
package ctsearch

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rating_pqc/pki/keyclass"
)

// DefaultBaseURL is the API's address.
const DefaultBaseURL = "https://api.certspotter.com/v1/issuances"

// Limits is one plan's published limits.
type Limits struct {
	SingleHostPerHour  int
	WholeDomainPerHour int
	PerMinute          int
	PerSecond          int
	Timeout            time.Duration
}

// Plans as published (Stage 0 plan, Cert Spotter plans table). Limits may be
// reduced under load, which the error handling covers.
var Plans = map[string]Limits{
	"small":  {100, 10, 75, 5, 15 * time.Second},
	"medium": {1000, 100, 500, 10, 60 * time.Second},
	"large":  {10000, 1000, 2000, 20, 90 * time.Second},
}

// Issuer is the issuing CA as the API reports it.
type Issuer struct {
	FriendlyName string `json:"friendly_name"`
	Name         string `json:"name"`
	PubkeySHA256 string `json:"pubkey_sha256"`
	PubkeyDER    []byte `json:"pubkey_der"`
	KeyClass     string `json:"key_class,omitempty"` // derived from PubkeyDER
}

// Issuance is one certificate issuance, deduplicated across logs.
type Issuance struct {
	ID         string    `json:"id"`
	DNSNames   []string  `json:"dns_names"`
	CertSHA256 string    `json:"cert_sha256"`
	Issuer     Issuer    `json:"issuer"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	Revoked    bool      `json:"revoked"`
}

// Result is the outcome of one discovery query.
type Result struct {
	Query     string        `json:"query"`
	Issuances []Issuance    `json:"issuances"`
	Pages     int           `json:"pages"`
	Truncated bool          `json:"truncated"`  // stopped at the page cap
	FromCache bool          `json:"from_cache"` // served from the 24-hour cache
	FellBack  bool          `json:"fell_back"`  // whole-domain query timed out; single-host queries used
	Elapsed   time.Duration `json:"elapsed_ns"`
}

// APIError is an error the API returned.
type APIError struct {
	Status     int
	Code       string `json:"code"`
	Message    string `json:"message"`
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	return fmt.Sprintf("certspotter: HTTP %d %s: %s", e.Status, e.Code, e.Message)
}

// IsTimeout reports whether err is the API's query timeout.
func IsTimeout(err error) bool {
	var e *APIError
	return errors.As(err, &e) && (e.Code == "timeout" || e.Status == http.StatusGatewayTimeout)
}

// Client is safe for concurrent use. In Stage 1 one discovery worker owns it,
// so the limiter can live in memory; a second worker would need it in the
// database.
type Client struct {
	BaseURL  string
	APIKey   string
	HTTP     *http.Client
	Limiter  *Limiter
	MaxPages int           // per query; default 10
	CacheTTL time.Duration // default 24 hours
	Now      func() time.Time
	Sleep    func(context.Context, time.Duration) error

	mu    sync.Mutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	r       Result
	expires time.Time
}

// New returns a client for a plan.
func New(apiKey, plan string) (*Client, error) {
	l, ok := Plans[plan]
	if !ok {
		return nil, fmt.Errorf("ctsearch: unknown plan %q", plan)
	}
	return &Client{BaseURL: DefaultBaseURL, APIKey: apiKey, HTTP: &http.Client{Timeout: l.Timeout + 10*time.Second}, Limiter: NewLimiter(l, nil)}, nil
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Domain discovers every unexpired issuance for a domain and its subdomains. If
// the whole-domain query times out, it falls back to single-host queries for the
// names the user typed, the apex and www.
func (c *Client) Domain(ctx context.Context, domain string, typed []string) (Result, error) {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	r, err := c.query(ctx, domain, true)
	if err == nil || !IsTimeout(err) {
		return r, err
	}
	names := map[string]bool{domain: true, "www." + domain: true}
	for _, n := range typed {
		names[strings.TrimSuffix(strings.ToLower(n), ".")] = true
	}
	out := Result{Query: domain, FellBack: true}
	start := c.now()
	seen := map[string]bool{}
	for n := range names {
		hr, err := c.query(ctx, n, false)
		if err != nil {
			return out, fmt.Errorf("fallback query %s: %w", n, err)
		}
		out.Pages += hr.Pages
		out.Truncated = out.Truncated || hr.Truncated
		for _, is := range hr.Issuances {
			if !seen[is.ID] {
				seen[is.ID] = true
				out.Issuances = append(out.Issuances, is)
			}
		}
	}
	out.Elapsed = c.now().Sub(start)
	return out, nil
}

// Host returns the issuances for one exact name.
func (c *Client) Host(ctx context.Context, host string) (Result, error) {
	return c.query(ctx, strings.TrimSuffix(strings.ToLower(host), "."), false)
}

func (c *Client) query(ctx context.Context, name string, subdomains bool) (Result, error) {
	key := fmt.Sprintf("%s|%v", name, subdomains)
	ttl := c.CacheTTL
	if ttl == 0 {
		ttl = 24 * time.Hour
	}
	c.mu.Lock()
	if e, ok := c.cache[key]; ok && c.now().Before(e.expires) {
		c.mu.Unlock()
		r := e.r
		r.FromCache = true
		return r, nil
	}
	c.mu.Unlock()
	maxPages := c.MaxPages
	if maxPages == 0 {
		maxPages = 10
	}
	start := c.now()
	res := Result{Query: name}
	after := ""
	for {
		if res.Pages == maxPages {
			res.Truncated = true
			break
		}
		page, err := c.page(ctx, name, subdomains, after)
		if err != nil {
			return res, err
		}
		res.Pages++
		if len(page) == 0 {
			break
		}
		res.Issuances = append(res.Issuances, page...)
		after = page[len(page)-1].ID
	}
	res.Elapsed = c.now().Sub(start)
	c.mu.Lock()
	if c.cache == nil {
		c.cache = map[string]cacheEntry{}
	}
	c.cache[key] = cacheEntry{res, c.now().Add(ttl)}
	c.mu.Unlock()
	return res, nil
}

// page fetches one page, waiting on the limiter and retrying as documented:
// rate_limited waits and retries; a server error retries three times with
// backoff; timeouts and other errors return to the caller.
func (c *Client) page(ctx context.Context, name string, subdomains bool, after string) ([]Issuance, error) {
	q := url.Values{"domain": {name}, "expand": {"dns_names", "issuer", "issuer.pubkey_der"}}
	if subdomains {
		q.Set("include_subdomains", "true")
	}
	if after != "" {
		q.Set("after", after)
	}
	serverErrors, rateLimited := 0, 0
	for {
		if c.Limiter != nil {
			if err := c.Limiter.Wait(ctx, subdomains); err != nil {
				return nil, err
			}
		}
		is, err := c.get(ctx, c.BaseURL+"?"+q.Encode())
		var e *APIError
		switch {
		case err == nil:
			return is, nil
		case errors.As(err, &e) && (e.Code == "rate_limited" || e.Status == http.StatusTooManyRequests) && rateLimited < 5:
			rateLimited++
			wait := e.RetryAfter
			if wait <= 0 {
				wait = time.Duration(rateLimited) * time.Second
			}
			if err := c.sleep(ctx, wait); err != nil {
				return nil, err
			}
		case errors.As(err, &e) && e.Status >= 500 && e.Status != http.StatusGatewayTimeout && e.Code != "timeout" && serverErrors < 3:
			serverErrors++
			if err := c.sleep(ctx, time.Duration(1<<serverErrors)*time.Second); err != nil {
				return nil, err
			}
		default:
			return nil, err
		}
	}
}

func (c *Client) get(ctx context.Context, u string) ([]Issuance, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("User-Agent", "pqr-ctsearch/1")
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		e := &APIError{Status: resp.StatusCode}
		_ = json.Unmarshal(b, e)
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil {
			e.RetryAfter = time.Duration(s) * time.Second
		}
		return nil, e
	}
	return ParseIssuances(b)
}

// ParseIssuances decodes one page of the API's answer and derives each
// issuer's key class from its public key. The answer is untrusted input.
func ParseIssuances(b []byte) ([]Issuance, error) {
	var is []Issuance
	if err := json.Unmarshal(b, &is); err != nil {
		return nil, fmt.Errorf("certspotter: %w", err)
	}
	for i := range is {
		if len(is[i].Issuer.PubkeyDER) > 0 {
			pub, _ := x509.ParsePKIXPublicKey(is[i].Issuer.PubkeyDER)
			is[i].Issuer.KeyClass = keyclass.Of(pub, is[i].Issuer.PubkeyDER)
		}
	}
	return is, nil
}

// Limiter holds token buckets for each published limit: per second and per
// minute shared, per hour separately for single-host and whole-domain queries.
type Limiter struct {
	mu                          sync.Mutex
	now                         func() time.Time
	sleep                       func(context.Context, time.Duration) error
	sec, min, hostHour, domHour *bucket
}

type bucket struct {
	cap, tokens float64
	per         time.Duration
	last        time.Time
}

func (b *bucket) refill(now time.Time) {
	if b.last.IsZero() {
		b.last = now
	}
	b.tokens += float64(now.Sub(b.last)) / float64(b.per) * b.cap
	if b.tokens > b.cap {
		b.tokens = b.cap
	}
	b.last = now
}

// wait returns how long until one token is available.
func (b *bucket) wait() time.Duration {
	if b.tokens >= 1 {
		return 0
	}
	return time.Duration((1 - b.tokens) / b.cap * float64(b.per))
}

// NewLimiter returns a limiter for l; now may be nil.
func NewLimiter(l Limits, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	mk := func(n int, per time.Duration) *bucket { return &bucket{cap: float64(n), tokens: float64(n), per: per} }
	return &Limiter{now: now, sec: mk(l.PerSecond, time.Second), min: mk(l.PerMinute, time.Minute),
		hostHour: mk(l.SingleHostPerHour, time.Hour), domHour: mk(l.WholeDomainPerHour, time.Hour)}
}

// Reserve takes a token from every bucket that applies, or returns how long to
// wait before trying again.
func (l *Limiter) Reserve(wholeDomain bool) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	hour := l.hostHour
	if wholeDomain {
		hour = l.domHour
	}
	var longest time.Duration
	for _, b := range []*bucket{l.sec, l.min, hour} {
		b.refill(now)
		if w := b.wait(); w > longest {
			longest = w
		}
	}
	if longest > 0 {
		return longest
	}
	for _, b := range []*bucket{l.sec, l.min, hour} {
		b.tokens--
	}
	return 0
}

// Wait blocks until a query may be sent.
func (l *Limiter) Wait(ctx context.Context, wholeDomain bool) error {
	for {
		d := l.Reserve(wholeDomain)
		if d == 0 {
			return nil
		}
		if l.sleep != nil {
			if err := l.sleep(ctx, d); err != nil {
				return err
			}
			continue
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}
