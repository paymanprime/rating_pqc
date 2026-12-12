// Command web serves the free check (Stage 1 plan, "The web application and
// its TLS front") and, from Stage 3, the buyer application under /app/, the
// supplier portal under /portal/ and the signer's grading queue under
// /staff/. Behind the Network Load Balancer it listens on :8443 for
// TLS and :8080 for plain HTTP (redirected), both behind PROXY protocol v2,
// and terminates TLS itself with the pinned server groups: X25519MLKEM768,
// SecP384r1MLKEM1024, SecP256r1MLKEM768, X25519, P-384 and P-256.
//
//	web            serve
//	web -dev :8000 serve plain HTTP locally, without the load balancer
//
// Configuration: docs/stage1/configuration.md.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"
	_ "time/tzdata" // campaign send times in the recipient's zone, in a distroless image

	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/web/responder"
	"github.com/paymanprime/rating_pqc/web/site"
)

func main() {
	dev := flag.String("dev", "", "serve plain HTTP on this address, for local development")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log, *dev); err != nil {
		log.Error("web stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, dev string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := appenv.Require("PQR_REPORTS_BUCKET", "PQR_MAIL_FROM", "PQR_TURNSTILE_SITE_KEY"); err != nil {
		return err
	}
	app, err := appenv.Load(ctx, log)
	if err != nil {
		return err
	}
	defer app.Close()
	base, err := url.Parse(app.Deps.BaseURL)
	if err != nil || base.Host == "" {
		return errors.New("PQR_BASE_URL is not a URL")
	}
	s, err := site.New(site.Config{BaseURL: app.Deps.BaseURL, SiteKey: appenv.Get("PQR_TURNSTILE_SITE_KEY"), CSRFKey: app.Secrets.CSRFKey,
		Insecure: dev != "", ScannerInfo: appenv.Get("PQR_SCANNER_INFO_URL"), ContactEmail: appenv.Get("PQR_CONTACT_EMAIL"),
		SecurityContact: appenv.Get("PQR_SECURITY_CONTACT")},
		app.Deps, &site.Turnstile{Secret: app.Secrets.Turnstile, Hostname: base.Hostname()},
		site.EmailChecker{LookupMX: net.DefaultResolver.LookupMX, LookupHost: net.DefaultResolver.LookupHost}, log)
	if err != nil {
		return err
	}
	a, err := app.AppServer(ctx, dev != "")
	if err != nil {
		return err
	}
	apiServer, err := app.API()
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	ah := a.Handler()
	mux.Handle("/evidence/v1/records", a.EvidenceHandler())
	mux.Handle("GET /export-keys.json", a.ExportKeysHandler())
	mux.Handle("/api/", apiServer.Handler())
	mux.Handle("/data/", app.DataAPI().Handler()) // Stage 6: the data API for platforms
	for _, p := range []string{"/app/", "/portal/", "/staff/"} {
		mux.Handle(p, ah)
	}
	mux.Handle("/", s.Handler())
	h := http.Handler(mux)
	if dev != "" {
		srv := &http.Server{Addr: dev, Handler: h, ReadHeaderTimeout: 10 * time.Second}
		go func() { <-ctx.Done(); _ = srv.Close() }()
		log.Info("serving plain HTTP for development", "addr", dev)
		return srv.ListenAndServe()
	}
	if err := appenv.Require("PQR_CERT_BUCKET", "PQR_CERT_CHAIN_KEY", "PQR_CERT_KEY_KEY"); err != nil {
		return err
	}
	certs := &responder.Reloader{Src: responder.S3Source{Get: app.AWS.GetObject, Bucket: appenv.Get("PQR_CERT_BUCKET"),
		ChainKey: appenv.Get("PQR_CERT_CHAIN_KEY"), KeyKey: appenv.Get("PQR_CERT_KEY_KEY")}, Names: []string{base.Hostname()}, Log: log}
	if err := certs.Reload(ctx); err != nil {
		return err
	}
	go certs.Run(ctx, time.Hour)

	tlsCfg := tlsconfig.ServerConfig(certs.GetCertificate)
	ln, err := net.Listen("tcp", ":8443")
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: h, TLSConfig: tlsCfg, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 32 << 10, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
	redirect := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		http.Redirect(w, r, app.Deps.BaseURL+r.URL.RequestURI(), http.StatusMovedPermanently)
	})}
	plain, err := net.Listen("tcp", ":8080")
	if err != nil {
		return err
	}
	go func() { _ = redirect.Serve(&site.ProxyListener{Listener: plain, Required: true}) }()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
		_ = redirect.Close()
	}()
	log.Info("serving", "base", app.Deps.BaseURL)
	err = srv.Serve(tls.NewListener(&site.ProxyListener{Listener: ln, Required: true}, tlsCfg))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
