package main

import (
	"context"
	"log/slog"

	"github.com/paymanprime/rating_pqc/connector"
	"github.com/paymanprime/rating_pqc/freecheck"
	"github.com/paymanprime/rating_pqc/grading"
	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/verify/e4"
	"github.com/paymanprime/rating_pqc/webhook"
)

// stage5 registers Stage 5's jobs in the worker and returns their
// schedulers: the risk-platform connector, reaching the buyers' instances
// through the webhook sender's guarded client (it refuses our own and
// special-purpose addresses after resolution); and double grading's weekly
// review, mailed to the signer when it raises an alert.
//
//	PQR_GRADING_ALERTS   who gets the weekly review's alerts (the signer)
func stage5(app *appenv.App, q *jobq.Queue, mail e4.Mailer, log *slog.Logger) []func(context.Context) error {
	d := app.Deps
	cj := &connector.Jobs{DB: d.DB, Key: app.ConnectorKey(), HTTP: webhook.Client(), Log: log,
		On: func(ctx context.Context) (bool, error) { return freecheck.BoolFlag(ctx, d.DB, "connectors") }}
	cj.Register(q)
	gj := &grading.Jobs{DB: d.DB, Metric: d.Metrics, Log: log}
	if to := appenv.Get("PQR_GRADING_ALERTS"); to != "" && mail != nil {
		gj.Alert = func(ctx context.Context, subject, body string) error {
			_, err := mail.Send(ctx, to, report.Email{Subject: subject, Text: body}, map[string]string{"kind": "grading-week"})
			return err
		}
	}
	gj.Register(q)
	return []func(context.Context) error{cj.Schedule, gj.Schedule}
}
