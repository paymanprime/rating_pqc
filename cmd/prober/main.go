// Command prober is the probing daemon on every probe host (Stage 1 plan,
// "Probes and conduct"). It keeps the signed deny list current, takes groups
// from its region's FIFO probe-jobs queue and writes results to the results
// bucket. Configuration comes from the environment:
//
//	AWS_REGION                 the probe host's region (its queue's region)
//	PQR_APP_REGION             the application account's region, where the buckets and keys are
//	PQR_PROBE_QUEUE_URL        this region's probe-jobs queue (application account)
//	PQR_RESULTS_BUCKET         results bucket (application account; write-only)
//	PQR_RECORDS_KMS_KEY_ID     the application key that encrypts handshake records (Stage 2)
//	PQR_DENYLIST_BUCKET        bucket holding denylist/signed.json
//	PQR_DENYLIST_KEY_ID        KMS key (ARN or alias ARN) whose public half verifies the list
//	PQR_DENYLIST_PUBKEY        or: a PEM file with that public key
//	PQR_SOURCE_ADDR            this host's Elastic IP (default: the instance's public IPv4 from IMDSv2)
//	PQR_PROBE_HOST             this host's name (default: the hostname)
//	PQR_REFUSE_PREFIXES        extra prefixes never to connect to: our VPC ranges
//	PQR_HEALTH_ADDR            health listener (default 127.0.0.1:9100)
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/probe/aia"
	"github.com/paymanprime/rating_pqc/probe/denylist"
	"github.com/paymanprime/rating_pqc/probe/guard"
	"github.com/paymanprime/rating_pqc/probe/prober"
	"github.com/paymanprime/rating_pqc/probe/ratelimit"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
)

type sqsQueue struct {
	c   *awsapi.Client
	url string
}

func (q sqsQueue) Receive(ctx context.Context) ([]prober.Message, error) {
	ms, err := q.c.ReceiveMessages(ctx, q.url, 10, 20*time.Second, 5*time.Minute)
	out := make([]prober.Message, len(ms))
	for i, m := range ms {
		out[i] = prober.Message{Body: m.Body, Receipt: m.ReceiptHandle}
	}
	return out, err
}
func (q sqsQueue) Delete(ctx context.Context, r string) error {
	return q.c.DeleteMessage(ctx, q.url, r)
}
func (q sqsQueue) Extend(ctx context.Context, r string, d time.Duration) error {
	return q.c.ChangeMessageVisibility(ctx, q.url, r, d)
}

type s3Store struct {
	c         *awsapi.Client
	bucket    string
	recordKey string
}

func (s s3Store) Put(ctx context.Context, k, ct string, b []byte) error {
	return s.c.PutObject(ctx, s.bucket, k, ct, b)
}

// PutRecord writes a handshake record once, under the application key. The
// bucket refuses records/ objects without that key, and the prober's role may
// write records but not read them.
func (s s3Store) PutRecord(ctx context.Context, k string, b []byte) error {
	err := s.c.PutObjectWith(ctx, s.bucket, k, "application/json", b, awsapi.PutOptions{IfAbsent: true, KMSKeyID: s.recordKey})
	if errors.Is(err, awsapi.ErrExists) {
		return nil // the key is the digest of the content: the same record
	}
	return err
}

// vpcGuard adds our own VPC ranges to the deny-list guard's refusals.
type vpcGuard struct {
	*denylist.Guard
	extra []netip.Prefix
}

func (g vpcGuard) CheckAddr(a netip.Addr, now time.Time) error {
	if err := g.Guard.CheckAddr(a, now); err != nil {
		return err
	}
	return guard.Check(a, g.extra...)
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("prober stopped", "err", err)
		os.Exit(1)
	}
}

func env(k string) string { return strings.TrimSpace(os.Getenv(k)) }

func publicKey(ctx context.Context, c *awsapi.Client) (*ecdsa.PublicKey, error) {
	if p := env("PQR_DENYLIST_PUBKEY"); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, errors.New("no PEM block in " + p)
		}
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		ec, ok := k.(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("deny-list key is not ECDSA")
		}
		return ec, nil
	}
	id := env("PQR_DENYLIST_KEY_ID")
	if id == "" {
		return nil, errors.New("set PQR_DENYLIST_KEY_ID or PQR_DENYLIST_PUBKEY")
	}
	return awsapi.KMSSigner{C: c, KeyID: id}.PublicKey(ctx)
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	for _, k := range []string{"AWS_REGION", "PQR_PROBE_QUEUE_URL", "PQR_RESULTS_BUCKET", "PQR_DENYLIST_BUCKET", "PQR_RECORDS_KMS_KEY_ID"} {
		if env(k) == "" {
			return fmt.Errorf("%s is not set", k)
		}
	}
	// Never probe with hellos nobody reviewed: the groups each probe sends must
	// be in the order the golden table records.
	if err := tlsconfig.CheckOrder(ctx); err != nil {
		return err
	}
	source := env("PQR_SOURCE_ADDR")
	if source == "" {
		ip, err := awsapi.InstanceMetadata(ctx, nil, "public-ipv4")
		if err != nil {
			return fmt.Errorf("PQR_SOURCE_ADDR is not set and instance metadata did not answer: %w", err)
		}
		source = ip
	}
	appRegion := env("PQR_APP_REGION")
	if appRegion == "" {
		appRegion = env("AWS_REGION")
	}
	c := awsapi.NewClient(appRegion)             // S3 and KMS, in the application account's region
	queue := awsapi.NewClient(env("AWS_REGION")) // this region's probe-jobs queue
	pub, err := publicKey(ctx, c)
	if err != nil {
		return err
	}
	var extra []netip.Prefix
	for _, s := range strings.Split(env("PQR_REFUSE_PREFIXES"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return fmt.Errorf("PQR_REFUSE_PREFIXES: %w", err)
			}
			extra = append(extra, p)
		}
	}
	dl := denylist.NewGuard(pub)
	g := vpcGuard{dl, extra}
	fetch := func(ctx context.Context) ([]byte, error) {
		return c.GetObject(ctx, env("PQR_DENYLIST_BUCKET"), "denylist/signed.json")
	}
	if b, err := fetch(ctx); err == nil {
		if err := dl.Update(b, time.Now()); err != nil {
			log.Warn("first deny list refused", "err", err)
		}
	}
	go dl.Run(ctx, fetch, 5*time.Minute, func(s denylist.Status) { log.Warn("deny list stale: probing stopped", "status", s) })

	host := env("PQR_PROBE_HOST")
	if host == "" {
		host, _ = os.Hostname()
	}
	lim := ratelimit.New(ratelimit.Default)
	p := &prober.Prober{
		Region: env("AWS_REGION"), ProbeHost: host, SourceAddr: source,
		Queue: sqsQueue{queue, env("PQR_PROBE_QUEUE_URL")}, Store: s3Store{c, env("PQR_RESULTS_BUCKET"), env("PQR_RECORDS_KMS_KEY_ID")},
		Guard: g, Limiter: lim, Log: log,
		Fetcher: &aia.Fetcher{
			Resolve: func(ctx context.Context, h string) ([]netip.Addr, error) {
				return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
			},
			CheckName: func(h string) error { return dl.CheckName(h, time.Now()) },
			CheckAddr: func(a netip.Addr) error { return g.CheckAddr(a, time.Now()) },
			Limiter:   lim,
			UserAgent: "pqr-prober/1 (+https://" + host + "/)",
		},
	}
	health := env("PQR_HEALTH_ADDR")
	if health == "" {
		health = "127.0.0.1:9100"
	}
	srv := &http.Server{Addr: health, ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		st := dl.Status(time.Now())
		if !st.MayProbe {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(st)
	})}
	go func() { _ = srv.ListenAndServe() }()
	defer srv.Close()
	log.Info("prober started", "region", p.Region, "host", host, "version", prober.Version)
	return p.Run(ctx)
}
