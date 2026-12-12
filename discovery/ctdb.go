package discovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/paymanprime/rating_pqc/pki/ctsearch"
	"github.com/paymanprime/rating_pqc/store"
)

// CacheTTL is how long a certificate-search answer is reused: a supplier
// that appears in many buyers' lists costs one query a day.
const CacheTTL = 24 * time.Hour

// Budget kinds.
const (
	BudgetWhole  = "whole"
	BudgetSingle = "single"
)

// DBCT is certificate search with the shared cache in the database, so the
// two worker tasks share answers. It implements CT.
type DBCT struct {
	DB     *sql.DB
	Client *ctsearch.Client
}

func cacheKey(name string, subdomains bool) string {
	if subdomains {
		return name + "|subdomains"
	}
	return name + "|host"
}

// Domain implements CT.
func (c *DBCT) Domain(ctx context.Context, domain string) (ctsearch.Result, error) {
	return c.cached(ctx, cacheKey(domain, true), func() (ctsearch.Result, error) { return c.Client.Domain(ctx, domain, nil) })
}

// Host implements CT.
func (c *DBCT) Host(ctx context.Context, host string) (ctsearch.Result, error) {
	return c.cached(ctx, cacheKey(host, false), func() (ctsearch.Result, error) { return c.Client.Host(ctx, host) })
}

func (c *DBCT) cached(ctx context.Context, key string, fetch func() (ctsearch.Result, error)) (ctsearch.Result, error) {
	var b []byte
	err := c.DB.QueryRowContext(ctx, `SELECT result FROM ct_cache WHERE query = $1 AND expires_at > now()`, key).Scan(&b)
	if err == nil {
		var r ctsearch.Result
		if err := json.Unmarshal(b, &r); err == nil {
			r.FromCache = true
			return r, nil
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return ctsearch.Result{}, err
	}
	r, err := fetch()
	if err != nil {
		return r, err
	}
	b, err = json.Marshal(r)
	if err != nil {
		return r, err
	}
	_, err = c.DB.ExecContext(ctx, `INSERT INTO ct_cache (query, result, expires_at) VALUES ($1, $2, now() + $3::interval)
		ON CONFLICT (query) DO UPDATE SET result = EXCLUDED.result, expires_at = EXCLUDED.expires_at`,
		key, b, "24 hours")
	return r, err
}

// IsCached reports whether a whole-domain answer for domain is in the cache.
func IsCached(ctx context.Context, q store.Querier, domain string) (bool, error) {
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ct_cache WHERE query = $1 AND expires_at > now() + interval '15 minutes')`,
		cacheKey(domain, true)).Scan(&ok)
	return ok, err
}

// Reserve takes n queries of a kind from this hour's budget if they fit
// under limit, atomically. It reports whether they did.
func Reserve(ctx context.Context, q store.Querier, kind string, n, limit int) (bool, error) {
	if n <= 0 {
		return true, nil
	}
	var used int
	err := q.QueryRowContext(ctx, `INSERT INTO ct_budget (hour, kind, used) VALUES (date_trunc('hour', now()), $1, $2)
		ON CONFLICT (hour, kind) DO UPDATE SET used = ct_budget.used + EXCLUDED.used
		WHERE ct_budget.used + EXCLUDED.used <= $3
		RETURNING used`, kind, n, limit).Scan(&used)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return used <= limit, nil
}

// Adjust corrects this hour's usage once actual pages are known.
func Adjust(ctx context.Context, q store.Querier, kind string, delta int) error {
	if delta == 0 {
		return nil
	}
	_, err := q.ExecContext(ctx, `INSERT INTO ct_budget (hour, kind, used) VALUES (date_trunc('hour', now()), $1, GREATEST($2, 0))
		ON CONFLICT (hour, kind) DO UPDATE SET used = GREATEST(ct_budget.used + $2, 0)`, kind, delta)
	return err
}

// Used returns this hour's usage of a kind.
func Used(ctx context.Context, q store.Querier, kind string) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COALESCE((SELECT used FROM ct_budget WHERE hour = date_trunc('hour', now()) AND kind = $1), 0)`, kind).Scan(&n)
	return n, err
}

// PagesPerDomain is the planning estimate for a whole-domain query, to be
// confirmed by Stage 0's smoke measurement.
const PagesPerDomain = 2

// Plan decides each domain's mode for a check: whole-domain search if the
// hour's budget covers every uncached domain at PagesPerDomain pages, else
// the fast path for the uncached domains, else no certificate search for
// them. Cached domains always use the whole-domain answer. It reserves the
// budget it plans to use.
func Plan(ctx context.Context, q store.Querier, domains []string, limits ctsearch.Limits) (map[string]string, error) {
	modes := map[string]string{}
	var uncached []string
	for _, d := range domains {
		ok, err := IsCached(ctx, q, d)
		if err != nil {
			return nil, err
		}
		if ok {
			modes[d] = ModeWhole
		} else {
			uncached = append(uncached, d)
		}
	}
	if len(uncached) == 0 {
		return modes, nil
	}
	mode := ModeWhole
	ok, err := Reserve(ctx, q, BudgetWhole, PagesPerDomain*len(uncached), limits.WholeDomainPerHour)
	if err != nil {
		return nil, err
	}
	if !ok {
		mode = ModeFastPath
		ok, err = Reserve(ctx, q, BudgetSingle, (len(FastPathLabels)+1)*len(uncached), limits.SingleHostPerHour)
		if err != nil {
			return nil, err
		}
		if !ok {
			mode = ModeNoCT
		}
	}
	for _, d := range uncached {
		modes[d] = mode
	}
	return modes, nil
}
