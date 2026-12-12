package main

import (
	"context"
	"log/slog"

	"github.com/paymanprime/rating_pqc/auditchain"
	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/profileadmin"
	"github.com/paymanprime/rating_pqc/ratings"
)

// stage6 registers Stage 6's jobs in the worker and returns their
// schedulers: the preview of a custom profile on its tenant's portfolio;
// the audit chain's hourly signed checkpoints (through the signing
// service), nightly check and daily delivery to customers' buckets.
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
	return []func(context.Context) error{aj.Schedule}
}
