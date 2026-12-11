// Command lab runs the lab host (Stage 1 plan, "Lab"): the matrix
// configurations on port 443, chosen by SNI under the lab domain (L16 and L17
// behind the drop filters of Stage 2's drop test), and the issuer file for L9
// on port 80. The Stage 2 Compose lab runs it too, for chain configurations
// 21 to 31 and drop configuration 19. Its security group admits only the probe
// hosts. The PKI is kept in a state file so a restart serves the same
// certificates; its roots are published to the results bucket, where the
// application reads them for lab checks.
//
//	lab -domain lab.scan.pqr.example -aia-base http://aia.lab.scan.pqr.example -state /var/lib/pqr-lab/pki.json
package main

import (
	"context"
	"errors"
	"flag"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/lab"
)

func main() {
	domain := flag.String("domain", "", "lab domain; the cases are l1.<domain> to l12.<domain>")
	aiaBase := flag.String("aia-base", "", "URL prefix of the issuer file, e.g. http://aia.<domain>")
	state := flag.String("state", "/var/lib/pqr-lab/pki.json", "where the PKI is kept between restarts")
	tlsAddr := flag.String("tls", ":443", "TLS listener")
	aiaAddr := flag.String("aia", ":80", "issuer-file listener")
	bucket := flag.String("publish-bucket", os.Getenv("PQR_RESULTS_BUCKET"), "bucket to publish the anchors to")
	key := flag.String("publish-key", "results/lab/anchors.pem", "key of the published anchors")
	anchorsFile := flag.String("anchors-file", "", "also write the anchors here (the Compose lab's shared volume)")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if *domain == "" || *aiaBase == "" {
		log.Error("set -domain and -aia-base")
		os.Exit(2)
	}
	if err := run(log, *domain, *aiaBase, *state, *tlsAddr, *aiaAddr, *bucket, *key, *anchorsFile); err != nil {
		log.Error("lab stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, domain, aiaBase, state, tlsAddr, aiaAddr, bucket, key, anchorsFile string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	p, err := lab.Load(state, time.Now())
	if err != nil || p.Domain != domain {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Warn("saved lab PKI not usable; generating a new one", "err", err)
		}
		if p, err = lab.New(domain, aiaBase, time.Now()); err != nil {
			return err
		}
		if err := p.Save(state); err != nil {
			return err
		}
	}
	if bucket != "" {
		region := os.Getenv("PQR_APP_REGION")
		if region == "" {
			region = os.Getenv("AWS_REGION")
		}
		c := awsapi.NewClient(region)
		if err := c.PutObject(ctx, bucket, key, "application/x-pem-file", p.AnchorsPEM()); err != nil {
			return err
		}
		log.Info("anchors published", "bucket", bucket, "key", key)
	}
	if anchorsFile != "" {
		if err := os.WriteFile(anchorsFile, p.AnchorsPEM(), 0o644); err != nil {
			return err
		}
	}
	tl, err := net.Listen("tcp", tlsAddr)
	if err != nil {
		return err
	}
	al, err := net.Listen("tcp", aiaAddr)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); tl.Close(); al.Close() }()
	go func() { _ = p.ServeAIA(al) }()
	for _, c := range p.Cases {
		log.Info("case", "id", c.ID, "host", c.Host, "expect", string(rune(c.Want)), "about", c.About)
	}
	return p.ServeTLS(tl)
}
