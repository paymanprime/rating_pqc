package main

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/dispute"
	"github.com/paymanprime/rating_pqc/freecheck"
	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/ratings"
	"github.com/paymanprime/rating_pqc/verify/e3"
	"github.com/paymanprime/rating_pqc/verify/e4"
	"github.com/paymanprime/rating_pqc/webhook"
)

// stage4 registers Stage 4's jobs (verified evidence, R2) and returns their
// schedulers.
func stage4(app *appenv.App, q *jobq.Queue, mail e4.Mailer, log *slog.Logger) []func(context.Context) error {
	d := app.Deps
	flag := func(name string) func(context.Context) (bool, error) {
		return func(ctx context.Context) (bool, error) { return freecheck.BoolFlag(ctx, d.DB, name) }
	}
	rc := &e4.Jobs{DB: d.DB, Mail: mail, Image: appenv.Get("PQR_EVIDENCE_IMAGE"), BaseURL: d.BaseURL,
		Upload: strings.TrimSuffix(d.BaseURL, "/") + "/evidence/v1/records", On: flag("signed_handshake"), Log: log}
	rc.Register(q)
	vj := &e3.Jobs{S: app.Verifiers(), On: flag("verifiers")}
	vj.Register(q)
	dj := &dispute.Jobs{DB: d.DB, Mail: mail, BaseURL: d.BaseURL, Alerts: appenv.Get("PQR_DISPUTE_ALERTS"), Log: log,
		Rescore: func(ctx context.Context, tx *sql.Tx, supplier string) error {
			_, err := jobq.Insert(ctx, tx, ratings.KindRescoreSupplier, "dispute:"+supplier+":"+fmt.Sprint(time.Now().Unix()/60),
				ratings.SupplierArgs{Supplier: supplier}, time.Time{})
			return err
		}}
	if b := appenv.Get("PQR_RESULTS_BUCKET"); b != "" {
		dj.Records = appenv.Bucket{C: app.AWS, Name: b}.Get
	}
	dj.Register(q)
	app.ExportJobs().Register(q)
	(&webhook.Sender{DB: d.DB, Log: log}).Register(q)
	// The extraction agent's jobs are not registered here: cmd/agent runs
	// them in its own task, whose only route out is to the model API.
	return []func(context.Context) error{rc.Schedule, vj.Schedule, dj.Schedule}
}
