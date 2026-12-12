// Package monitor runs daily monitoring (Stage 3 plan, "Monitoring"): the
// day's plan, dispatch under shared rate limits, the R1 probes' groups to
// three regions, and ingest with the majority of regions and change
// detection.
package monitor

import (
	"context"
	"database/sql"
	"time"
)

// Bucket is one dispatch-time limit: tokens refill at Rate a second up to
// Burst. Stage 1's limits: 1 a second per virtual host (address, port and
// name), 10 per address, 50 per CDN address.
type Bucket struct {
	Key         string
	Rate, Burst float64
}

// Limits for a job's buckets.
func VHost(addr string, port int, name string) Bucket {
	return Bucket{"vhost:" + addr + ":" + itoa(port) + ":" + name, 1, 1}
}
func Addr(addr string) Bucket    { return Bucket{"addr:" + addr, 10, 10} }
func CDNAddr(addr string) Bucket { return Bucket{"cdn:" + addr, 50, 50} }

func itoa(n int) string {
	var b [20]byte
	i := len(b)
	for n >= 10 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	i--
	b[i] = byte('0' + n)
	return string(b[i:])
}

// Take takes one token from every bucket in one transaction, or none. It
// returns zero and the instant the tokens were counted when the job may go,
// or how long to wait before asking again. The transaction must act as the
// service principal.
func Take(ctx context.Context, tx *sql.Tx, bs []Bucket) (time.Duration, time.Time, error) {
	keys := make([]string, len(bs))
	rates := make([]float64, len(bs))
	bursts := make([]float64, len(bs))
	for i, b := range bs {
		keys[i], rates[i], bursts[i] = b.Key, b.Rate, b.Burst
	}
	var wait float64
	var at time.Time
	err := tx.QueryRowContext(ctx, `SELECT wait_s, granted_at FROM pqr.take($1, $2, $3)`,
		pqArray(keys), pqFloats(rates), pqFloats(bursts)).Scan(&wait, &at)
	return time.Duration(wait * float64(time.Second)), at, err
}
