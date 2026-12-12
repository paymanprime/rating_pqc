package main

import (
	"context"
	"log/slog"

	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/profileadmin"
	"github.com/paymanprime/rating_pqc/ratings"
)

// stage6 registers Stage 6's jobs in the worker and returns their
// schedulers: the preview of a custom profile on its tenant's portfolio.
func stage6(app *appenv.App, q *jobq.Queue, log *slog.Logger) []func(context.Context) error {
	d := app.Deps
	rd := &ratings.Deps{DB: d.DB}
	pj := &profileadmin.Jobs{DB: d.DB, Method: rd.MethodAt, Log: log}
	pj.Register(q)
	return nil
}
