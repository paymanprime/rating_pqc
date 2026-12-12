// Package region routes a request for a tenant to the stack the tenant lives
// in (Stage 5 plan, "Routing"). Every tenant has a home region, recorded in
// the directory when it is created (residency). A stack never serves another
// region's tenant: the web application redirects to the right host, and the
// API answers 421 with the right base URL.
package region

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/paymanprime/rating_pqc/residency"
	"github.com/paymanprime/rating_pqc/store"
)

// Config is this stack's region and every region's base URL.
type Config struct {
	Local string            // us or eu
	URLs  map[string]string // region -> base URL, such as https://eu.app.pqr.example
}

// Parse reads PQR_REGION and PQR_REGION_URLS ("us=https://...,eu=https://...").
// With neither set, the stack is the US one and knows no other: every tenant
// is local, as before Stage 5.
func Parse(local, urls string) (Config, error) {
	c := Config{Local: local, URLs: map[string]string{}}
	if c.Local == "" {
		c.Local = residency.US
	}
	if !residency.Valid(c.Local) {
		return c, fmt.Errorf("region: %q", c.Local)
	}
	for _, kv := range strings.Split(urls, ",") {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !residency.Valid(k) || !strings.HasPrefix(v, "https://") || strings.ContainsAny(v, " \"'<>") {
			return c, fmt.Errorf("region: PQR_REGION_URLS entry %q", kv)
		}
		c.URLs[k] = strings.TrimRight(v, "/")
	}
	return c, nil
}

// Elsewhere is where a tenant lives if not here: its region and base URL.
// A tenant the directory does not know is not redirected (the caller
// refuses it as unknown).
func (c Config) Elsewhere(ctx context.Context, q store.Querier, tenant string) (string, string, error) {
	r, err := residency.RegionOf(ctx, q, tenant)
	if err != nil || r == "" || r == c.local() {
		return "", "", err
	}
	return r, c.URLs[r], nil
}

func (c Config) local() string {
	if c.Local == "" {
		return residency.US
	}
	return c.Local
}

// Regions lists the configured regions.
func (c Config) Regions() []string {
	var out []string
	for r := range c.URLs {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// KeyRegion is the region an API key's identifier names: keys made from
// Stage 5 begin with it; older keys (24 hex digits) were made in the US.
func KeyRegion(id string) string {
	if len(id) >= 2 && residency.Valid(id[:2]) {
		return id[:2]
	}
	return residency.US
}
