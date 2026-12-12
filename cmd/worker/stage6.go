package main

import (
	"context"
	"log/slog"

	"github.com/paymanprime/rating_pqc/auditchain"
	"github.com/paymanprime/rating_pqc/dirsync"
	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/platform"
	"github.com/paymanprime/rating_pqc/profileadmin"
	"github.com/paymanprime/rating_pqc/ratings"
)

// stage6 registers Stage 6's jobs in the worker and returns their
// schedulers: the preview of a custom profile on its tenant's portfolio;
// the audit chain's hourly signed checkpoints (through the signing
// service), nightly check and daily delivery to customers' buckets; and
// directory sync's poll and nightly comparison; and the data API's
// hourly metering; and the on-premises verifier's batch signing.
func stage6(app *appenv.App, q *jobq.Queue, log *slog.Logger) []func(context.Context) error {
	d := app.Deps
	rd := &ratings.Deps{DB: d.DB}
	pj := &profileadmin.Jobs{DB: d.DB, Method: rd.MethodAt, Log: log}
	pj.Register(q)
	aj := &auditchain.Jobs{DB: d.DB, Signer: app.AuditSigner(), Metric: d.Metrics, Log: log}
	if app.AWS != nil {
		aj.Bucket = app.AWS
	}
	if aj.Signer == nil {
		log.Warn("audit checkpoints are not signed: PQR_EXPORT_SIGNER_FUNCTION is not set")
	}
	aj.Register(q)
	// Directory sync: the broker's events each minute, the nightly
	// comparison; off without the broker's key.
	dj := &dirsync.Jobs{DB: d.DB, Broker: app.DirectoryBroker(), Metric: d.Metrics, Log: log}
	dj.Register(q)
	if dj.Broker == nil {
		log.Info("directory sync is off: the secret has no workos_api_key")
	}
	// The data API's metering: hourly batches, sent to Stripe.
	mj := &platform.Jobs{DB: d.DB, Sink: app.Meter(), Metric: d.Metrics, Log: log}
	mj.Register(q)
	if mj.Sink == nil {
		log.Info("data API usage is batched but not billed: no stripe_api_key or PQR_STRIPE_METER_EVENT")
	}
	// The on-premises verifier: batches signed through the signing service.
	oj := app.OnPrem(nil)
	oj.Register(q)
	return []func(context.Context) error{aj.Schedule, dj.Schedule, mj.Schedule, oj.Schedule}
}
