package monitor

import (
	"context"
	"database/sql"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Freshness (Stage 6, G-1 and X-11): at about 4,000 suppliers, 99.5% of the
// endpoints we monitor must have been observed within the last 26 hours.
// The hourly job reports the share, and how many suppliers are monitored.
const (
	KindFreshness   = "freshness"
	FreshWithin     = 26 * time.Hour
	FreshnessTarget = 99.5 // percent
)

// Freshness is one reading.
type Freshness struct {
	Wanted, Fresh, Suppliers int64
}

// Percent is the share of wanted targets observed within FreshWithin.
func (f Freshness) Percent() float64 {
	if f.Wanted == 0 {
		return 100
	}
	return 100 * float64(f.Fresh) / float64(f.Wanted)
}

// ReadFreshness reads it now, as the service.
func (d *Deps) ReadFreshness(ctx context.Context) (Freshness, error) {
	var f Freshness
	err := tenancy.Tx(ctx, d.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT wanted, fresh, suppliers FROM pqr.freshness($1::interval)`,
			FreshWithin.String()).Scan(&f.Wanted, &f.Fresh, &f.Suppliers)
	})
	return f, err
}

func (d *Deps) freshness(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
	f, err := d.ReadFreshness(ctx)
	if err != nil {
		return err
	}
	if d.Metric != nil {
		d.Metric(ctx, "ObservedWithin26hPercent", f.Percent())
		d.Metric(ctx, "EndpointsMonitored", float64(f.Wanted))
		d.Metric(ctx, "SuppliersMonitored", float64(f.Suppliers))
	}
	return nil
}
