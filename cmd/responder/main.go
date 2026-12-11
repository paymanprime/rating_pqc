// Command responder runs on every probe host. It serves the probe description
// file, the scanner page, the address lists and the opt-out form.
//
//	responder                          # serve, config from $RESPONDER_CONFIG (JSON or a path)
//	responder -healthcheck URL         # container health check
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/web/responder"
)

type sqsQueue struct {
	c   *awsapi.Client
	url string
}

func (q sqsQueue) Send(ctx context.Context, b string) (string, error) {
	return q.c.SendMessage(ctx, q.url, b)
}

type logQueue struct{ log *slog.Logger }

func (q logQueue) Send(_ context.Context, b string) (string, error) {
	q.log.Warn("no opt-out queue configured; request logged only", "request", b)
	return "local", nil
}

func main() {
	health := flag.String("healthcheck", "", "GET this URL and exit 0 on HTTP 200")
	cfgPath := flag.String("config", os.Getenv("RESPONDER_CONFIG"), "config JSON or path")
	flag.Parse()
	if *health != "" {
		c := http.Client{Timeout: 3 * time.Second}
		resp, err := c.Get(*health)
		if err != nil || resp.StatusCode != http.StatusOK {
			fmt.Fprintln(os.Stderr, "unhealthy:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(*cfgPath, log); err != nil {
		log.Error("responder stopped", "err", err)
		os.Exit(1)
	}
}

func run(cfgPath string, log *slog.Logger) error {
	cfg, err := responder.LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	aws := awsapi.NewClient("")
	var q responder.Queue = logQueue{log}
	if cfg.OptOutQueueURL != "" {
		q = sqsQueue{aws, cfg.OptOutQueueURL}
	}
	var src responder.CertSource = responder.DirSource{Dir: cfg.Cert.Dir}
	if cfg.Cert.Dir == "" {
		src = responder.S3Source{Get: aws.GetObject, Bucket: cfg.Cert.Bucket, ChainKey: cfg.Cert.ChainKey, KeyKey: cfg.Cert.KeyKey}
	}
	certs := &responder.Reloader{Src: src, Names: cfg.Names(), Log: log}
	for attempt := 0; ; attempt++ { // wait for the first certificate, but keep serving port 80
		if err = certs.Reload(ctx); err == nil || attempt == 2 {
			break
		}
		time.Sleep(5 * time.Second)
	}
	if err != nil {
		log.Error("no certificate yet; HTTPS will fail until the hourly reload finds one", "err", err)
	}
	go certs.Run(ctx, time.Hour)

	s := responder.NewServer(cfg, q, log)
	https := &http.Server{Addr: cfg.ListenHTTPS, Handler: s.HTTPS(), TLSConfig: tlsconfig.ServerConfig(certs.GetCertificate),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8 << 10}
	plain := &http.Server{Addr: cfg.ListenHTTP, Handler: s.HTTP(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
	errc := make(chan error, 2)
	go func() { errc <- https.ListenAndServeTLS("", "") }()
	go func() { errc <- plain.ListenAndServe() }()
	log.Info("responder started", "names", len(cfg.Names()), "cert_not_after", certs.NotAfter())
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = https.Shutdown(sctx)
	_ = plain.Shutdown(sctx)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
