package main

import (
	"context"
	"log/slog"

	"github.com/paymanprime/rating_pqc/connector"
	"github.com/paymanprime/rating_pqc/freecheck"
	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/webhook"
)

// stage5 registers Stage 5's jobs in the worker and returns their
// schedulers: the risk-platform connector, reaching the buyers' instances
// through the webhook sender's guarded client (it refuses our own and
// special-purpose addresses after resolution).
func stage5(app *appenv.App, q *jobq.Queue, log *slog.Logger) []func(context.Context) error {
	d := app.Deps
	cj := &connector.Jobs{DB: d.DB, Key: app.ConnectorKey(), HTTP: webhook.Client(), Log: log,
		On: func(ctx context.Context) (bool, error) { return freecheck.BoolFlag(ctx, d.DB, "connectors") }}
	cj.Register(q)
	return []func(context.Context) error{cj.Schedule}
}
