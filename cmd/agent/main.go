// Command agent runs the extraction agent's jobs, and nothing else (Stage 4
// plan, "The extraction agent"): it claims only agent_extract jobs, reads a
// converted document's text and the bank, calls the model, and stores what
// the guard passes as proposals for the signer. Its task's network allows
// only the database, the converted bucket (through the VPC endpoint) and
// the model API; it has no tools.
//
//	agent          run
//	agent health   exit 0 if the local health endpoint answers
//
// Configuration: docs/stage4/configuration.md (PQR_MODEL_API, PQR_MODEL_URL,
// PQR_MODEL_NAME, PQR_MODEL_KEY, PQR_CONVERTED_BUCKET).
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/jobq"
)

const healthAddr = "127.0.0.1:8082"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "health" {
		resp, err := http.Get("http://" + healthAddr + "/healthz")
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		os.Exit(0)
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("agent stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := appenv.Require("PQR_CONVERTED_BUCKET"); err != nil {
		return err
	}
	app, err := appenv.LoadAgent(ctx, log)
	if err != nil {
		return err
	}
	defer app.Close()
	ag := app.Agent()
	if ag == nil {
		return errors.New("no model configured: set PQR_MODEL_API, PQR_MODEL_URL, PQR_MODEL_NAME and PQR_MODEL_KEY (or PQR_MODEL_API=bedrock and PQR_MODEL_NAME)")
	}
	host, _ := os.Hostname()
	q := &jobq.Queue{DB: app.Deps.DB, Worker: "agent-" + host, Workers: 2, Log: log}
	ag.Register(q)
	srv := &http.Server{Addr: healthAddr, ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := app.Deps.DB.PingContext(r.Context()); err != nil {
			http.Error(w, "database", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})}
	go func() { _ = srv.ListenAndServe() }()
	defer srv.Close()
	log.Info("agent started", "model", ag.Model.Name())
	return q.Work(ctx)
}
