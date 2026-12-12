// Command prober is the probing daemon on every probe host (Stage 1 plan,
// "Probes and conduct"). It keeps the signed deny list current, takes groups
// from its region's FIFO probe-jobs queue and writes results to the results
// bucket. Configuration comes from the environment:
//
//	AWS_REGION                 the probe host's region (its queue's region)
//	PQR_APP_REGION             the application account's region, where the buckets and keys are
//	PQR_PROBE_QUEUE_URL        this region's probe-jobs queue (application account)
//	PQR_RESULTS_BUCKET         results bucket (application account; write-only)
//	PQR_RESULTS_REGION         the results bucket's region, if not PQR_APP_REGION (Stage 5: the
//	                           EU stack's probers write to its bucket in eu-central-1; the deny
//	                           list stays the US stack's)
//	PQR_RECORDS_KMS_KEY_ID     optional: the key ARN to name when writing records; by default the
//	                           bucket's default key, the application key, which the bucket requires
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
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/internal/tools/v1b"
	"github.com/paymanprime/rating_pqc/probe/aia"
	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/denylist"
	"github.com/paymanprime/rating_pqc/probe/guard"
	"github.com/paymanprime/rating_pqc/probe/mtc"
	"github.com/paymanprime/rating_pqc/probe/prober"
	"github.com/paymanprime/rating_pqc/probe/ratelimit"
	"github.com/paymanprime/rating_pqc/probe/sshprobe"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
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
	if len(os.Args) > 1 && os.Args[1] == "v1b" {
		if err := runV1B(log, os.Args[2:]); err != nil {
			log.Error("v1b stopped", "err", err)
			os.Exit(1)
		}
		return
	}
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

// probeHost is what every probing mode needs: the address we probe from,
// the deny-list guard (kept current in the background) and the limiter.
type probeHost struct {
	c      *awsapi.Client // S3 and KMS, in the application account's region
	source string
	dl     *denylist.Guard
	g      vpcGuard
	lim    *ratelimit.Limiter
	name   string
}

func newProbeHost(ctx context.Context, log *slog.Logger) (*probeHost, error) {
	for _, k := range []string{"AWS_REGION", "PQR_RESULTS_BUCKET", "PQR_DENYLIST_BUCKET"} {
		if env(k) == "" {
			return nil, fmt.Errorf("%s is not set", k)
		}
	}
	// Never probe with hellos nobody reviewed: the groups each probe sends must
	// be in the order the golden table records.
	if err := tlsconfig.CheckOrder(ctx); err != nil {
		return nil, err
	}
	source := env("PQR_SOURCE_ADDR")
	if source == "" {
		ip, err := awsapi.InstanceMetadata(ctx, nil, "public-ipv4")
		if err != nil {
			return nil, fmt.Errorf("PQR_SOURCE_ADDR is not set and instance metadata did not answer: %w", err)
		}
		source = ip
	}
	appRegion := env("PQR_APP_REGION")
	if appRegion == "" {
		appRegion = env("AWS_REGION")
	}
	c := awsapi.NewClient(appRegion)
	pub, err := publicKey(ctx, c)
	if err != nil {
		return nil, err
	}
	var extra []netip.Prefix
	for _, s := range strings.Split(env("PQR_REFUSE_PREFIXES"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("PQR_REFUSE_PREFIXES: %w", err)
			}
			extra = append(extra, p)
		}
	}
	dl := denylist.NewGuard(pub)
	fetch := func(ctx context.Context) ([]byte, error) {
		return c.GetObject(ctx, env("PQR_DENYLIST_BUCKET"), "denylist/signed.json")
	}
	if b, err := fetch(ctx); err == nil {
		if err := dl.Update(b, time.Now()); err != nil {
			log.Warn("first deny list refused", "err", err)
		}
	}
	go dl.Run(ctx, fetch, 5*time.Minute, func(s denylist.Status) { log.Warn("deny list stale: probing stopped", "status", s) })
	name := env("PQR_PROBE_HOST")
	if name == "" {
		name, _ = os.Hostname()
	}
	return &probeHost{c: c, source: source, dl: dl, g: vpcGuard{dl, extra}, lim: ratelimit.New(ratelimit.Default), name: name}, nil
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if env("PQR_PROBE_QUEUE_URL") == "" {
		return errors.New("PQR_PROBE_QUEUE_URL is not set")
	}
	ph, err := newProbeHost(ctx, log)
	if err != nil {
		return err
	}
	c, dl, g, lim, host, source := ph.c, ph.dl, ph.g, ph.lim, ph.name, ph.source
	queue := awsapi.NewClient(env("AWS_REGION")) // this region's probe-jobs queue
	results := c.In(env("PQR_RESULTS_REGION"))
	// Stage 5: Merkle Tree Certificate detection, once the trust_anchors code
	// point and the MTC CAs are known (PQR_MTC="ext=0x...;cas=ID,ID").
	mtcCfg, err := mtc.ParseConfig(os.Getenv("PQR_MTC"))
	if err != nil {
		return err
	}
	p := &prober.Prober{
		Region: env("AWS_REGION"), ProbeHost: host, SourceAddr: source,
		Queue: sqsQueue{queue, env("PQR_PROBE_QUEUE_URL")}, Store: s3Store{results, env("PQR_RESULTS_BUCKET"), env("PQR_RECORDS_KMS_KEY_ID")},
		Guard: g, Limiter: lim, Log: log,
		// Stage 3: EHLO names this host, whose web page is the probing notice;
		// the SSH version string names the scanner zone; DNSKEY asks the VPC's
		// resolver, which validates DNSSEC (infra/modules/probe_region).
		Monitor: prober.Monitor{Resolver: envOr("PQR_DNSSEC_RESOLVER", "169.254.169.253:53"), Helo: host,
			SSHVersion: sshprobe.VersionFor(envOr("PQR_SCANNER_ZONE", host)), MTC: mtcCfg},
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

// runV1B is the field-agreement harness on a probe host (Stage 2 plan,
// V1(b)), run as a one-off task: it reads the phase's hosts from the results
// bucket, runs P1a and OpenSSL's s_client against each from this host's
// address, under the same guard and limiter as the daemon, and writes the
// results back.
//
//	prober v1b -run ID -phase first|rerun [-openssl PATH]
func runV1B(log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("v1b", flag.ExitOnError)
	run := fs.String("run", "", "run ID")
	phase := fs.String("phase", v1b.PhaseFirst, "first or rerun")
	openssl := fs.String("openssl", filepath.Join(env("KO_DATA_PATH"), "openssl"), "OpenSSL 3.6 binary (the image carries a static build)")
	_ = fs.Parse(args)
	if *run == "" || (*phase != v1b.PhaseFirst && *phase != v1b.PhaseRerun) {
		return errors.New("usage: prober v1b -run ID -phase first|rerun")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ph, err := newProbeHost(ctx, log)
	if err != nil {
		return err
	}
	b, err := ph.c.GetObject(ctx, env("PQR_RESULTS_BUCKET"), v1b.InputKey(*run, *phase))
	if err != nil {
		return err
	}
	var entries []v1b.Entry
	if err := json.Unmarshal(b, &entries); err != nil {
		return err
	}
	now := time.Now
	dial := tlsprobe.GuardedDial(func(a netip.Addr) error { return ph.g.CheckAddr(a, now()) }, tlsprobe.DefaultConnectTimeout)
	h := &v1b.Harness{
		TLS: &tlsprobe.Prober{Dial: dial}, Codec: &codecprobe.Runner{Dial: dial}, OpenSSL: *openssl, Guard: ph.g, Region: env("AWS_REGION"),
		Acquire: func(ctx context.Context, a netip.Addr, host string) (func(), error) {
			return ph.lim.Acquire(ctx, netip.AddrPortFrom(a, 443), host, false)
		},
		Resolve: func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", h)
		},
	}
	log.Info("v1b started", "run", *run, "phase", *phase, "hosts", len(entries), "source", ph.source)
	res, err := v1b.RunAll(ctx, h, entries, func(f string, a ...any) { log.Info(fmt.Sprintf(f, a...)) })
	out, merr := json.Marshal(res)
	if merr != nil {
		return merr
	}
	// What was measured is written even if the run stopped early.
	if perr := ph.c.PutObject(ctx, env("PQR_RESULTS_BUCKET"), v1b.ResultKey(*run, *phase, env("AWS_REGION")), "application/json", out); perr != nil {
		return perr
	}
	log.Info("v1b done", "results", len(res))
	return err
}

func envOr(k, def string) string {
	if v := env(k); v != "" {
		return v
	}
	return def
}
