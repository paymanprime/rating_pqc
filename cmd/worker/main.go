// Command worker runs the free check's jobs (Stage 1 plan, "The pipeline"):
// the job queue, the minute watchdog, the hourly canary, the daily purge, and
// the consumer of the results-events queue, which turns each probe result
// written to the results bucket into an ingest job. From Stage 3 it also
// sends campaigns and reminders, discovers imported suppliers, plans,
// dispatches and ingests monitoring, rates suppliers (on a confirmed change,
// a grade, and daily) and mails triage changes, and consumes SES delivery
// events (PQR_SES_EVENTS_QUEUE) and the sandbox's conversion results
// (PQR_CONVERSION_RESULTS_QUEUE).
//
//	worker          run
//	worker health   exit 0 if the local health endpoint answers (container health check)
//
// Configuration: docs/stage1/configuration.md.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/paymanprime/rating_pqc/discovery"
	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/freecheck"
	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/pki/cdnranges"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/ratings"
)

const healthAddr = "127.0.0.1:8081"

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
		log.Error("worker stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := appenv.Require("PQR_RESULTS_EVENTS_QUEUE", "PQR_REPORTS_BUCKET", "PQR_RESULTS_BUCKET", "PQR_REFDATA_BUCKET", "PQR_PROBE_QUEUES", "PQR_MAIL_FROM"); err != nil {
		return err
	}
	app, err := appenv.Load(ctx, log)
	if err != nil {
		return err
	}
	defer app.Close()
	d := app.Deps
	if d.CT == nil {
		return fmt.Errorf("no certificate-search key in the application secret")
	}
	host, _ := os.Hostname()
	q := &jobq.Queue{DB: d.DB, Worker: host, Workers: 8, Log: log}
	d.Register(q)
	ev := &evidence.Deps{DB: d.DB, Mail: d.Mail, TokenKey: app.CampaignTokenKey(), BaseURL: d.BaseURL,
		Discover: discoverer{d}, CTBudget: d.CTLimits.WholeDomainPerHour / 2, Log: log}
	if from := appenv.Get("PQR_CAMPAIGN_FROM"); from != "" {
		ev.Mail = appenv.Mail{C: app.AWS, From: from, ConfigSet: appenv.Get("PQR_CAMPAIGN_CONFIG_SET")}
	}
	ev.Register(q)
	mon := monitoring(app, log)
	if mon != nil {
		mon.Register(q)
	}
	rt := &ratings.Deps{DB: d.DB, Mail: ev.Mail, BaseURL: d.BaseURL, Log: log}
	rt.Register(q)
	more := stage4(app, q, ev.Mail, log)
	more = append(more, stage5(app, q, ev.Mail, log)...)
	more = append(more, stage6(app, q, log)...)

	go schedule(ctx, d, ev, mon, rt, log, more...)
	go consumeEvents(ctx, app, mon, log)
	if queue := appenv.Get("PQR_SES_EVENTS_QUEUE"); queue != "" {
		go consume(ctx, app, log, queue, func(body []byte) error {
			e, ok := evidence.ParseSESEvent(body)
			if !ok {
				return nil // a delivery or other event we do not act on
			}
			return ev.EnqueueMailEvent(ctx, e)
		})
	}
	if queue := appenv.Get("PQR_CONVERSION_RESULTS_QUEUE"); queue != "" {
		go consume(ctx, app, log, queue, func(body []byte) error {
			var c evidence.Converted
			if err := json.Unmarshal(body, &c); err != nil || c.Artefact == "" {
				log.Warn("unreadable conversion result; dropped", "err", err)
				return nil
			}
			_, err := jobq.Insert(ctx, d.DB, evidence.KindConverted, c.Artefact+":"+c.State, c, time.Time{})
			return err
		})
	}
	srv := &http.Server{Addr: healthAddr, ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := d.DB.PingContext(r.Context()); err != nil {
			http.Error(w, "database", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})}
	go func() { _ = srv.ListenAndServe() }()
	defer srv.Close()
	log.Info("worker started", "host", host, "regions", d.Regions)
	return q.Work(ctx)
}

// schedule enqueues the periodic jobs. Every worker does this; the job keys
// (the minute, the hour, the day) make each run happen once.
func schedule(ctx context.Context, d *freecheck.Deps, ev *evidence.Deps, mon *monitor.Deps, rt *ratings.Deps, log *slog.Logger,
	more ...func(context.Context) error) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	fs := append([]func(context.Context) error{d.ScheduleWatchdog, d.ScheduleCanary, d.SchedulePurge, ev.ScheduleCampaigns, rt.Schedule}, more...)
	if mon != nil {
		fs = append(fs, mon.Schedule)
	}
	for {
		for _, f := range fs {
			if err := f(ctx); err != nil && ctx.Err() == nil {
				log.Error("schedule", "err", err)
			}
		}
		select {
		case <-t.C:
		case <-ctx.Done():
			return
		}
	}
}

// consumeEvents reads the results-events queue (S3 notifications for objects
// under results/groups/) and queues an ingest job per object.
func consumeEvents(ctx context.Context, app *appenv.App, mon *monitor.Deps, log *slog.Logger) {
	queue := appenv.Get("PQR_RESULTS_EVENTS_QUEUE")
	for ctx.Err() == nil {
		msgs, err := app.AWS.ReceiveMessages(ctx, queue, 10, 20*time.Second, 2*time.Minute)
		if err != nil {
			if ctx.Err() == nil {
				log.Error("results events", "err", err)
				time.Sleep(5 * time.Second)
			}
			continue
		}
		for _, m := range msgs {
			keys, err := freecheck.ParseS3Event([]byte(m.Body))
			if err != nil {
				log.Warn("unreadable results event; dropped", "err", err)
			}
			ok := true
			for _, k := range keys {
				if err := app.Deps.EnqueueIngest(ctx, k); err != nil {
					log.Error("enqueue ingest", "key", k, "err", err)
					ok = false
				}
			}
			// Stage 3: monitoring's results arrive on the same queue.
			mkeys, _ := monitor.ResultKeys([]byte(m.Body))
			for _, k := range mkeys {
				if mon == nil {
					log.Warn("a monitoring result, but monitoring is not configured; dropped", "key", k)
					continue
				}
				if err := mon.EnqueueIngest(ctx, k); err != nil {
					log.Error("enqueue monitor ingest", "key", k, "err", err)
					ok = false
				}
			}
			if ok {
				if err := app.AWS.DeleteMessage(ctx, queue, m.ReceiptHandle); err != nil {
					log.Error("delete event", "err", err)
				}
			}
		}
	}
}

// consume reads an SQS queue and hands each message to f, deleting it once f
// succeeds; a failed message returns after its visibility timeout.
func consume(ctx context.Context, app *appenv.App, log *slog.Logger, queue string, f func([]byte) error) {
	for ctx.Err() == nil {
		msgs, err := app.AWS.ReceiveMessages(ctx, queue, 10, 20*time.Second, 2*time.Minute)
		if err != nil {
			if ctx.Err() == nil {
				log.Error("queue", "queue", queue, "err", err)
				time.Sleep(5 * time.Second)
			}
			continue
		}
		for _, m := range msgs {
			if err := f([]byte(m.Body)); err != nil {
				log.Error("queue message", "queue", queue, "err", err)
				continue
			}
			if err := app.AWS.DeleteMessage(ctx, queue, m.ReceiptHandle); err != nil {
				log.Error("delete message", "queue", queue, "err", err)
			}
		}
	}
}

// discoverer runs Stage 1's discovery for an imported supplier, with the
// free check's certificate search, resolver, CDN ranges and guard.
type discoverer struct{ d *freecheck.Deps }

func (x discoverer) Discover(ctx context.Context, l discovery.Line, mode string) (discovery.Outcome, error) {
	var set cdnranges.Set
	if x.d.Ref != nil {
		s, err := x.d.Ref.CDN(ctx)
		if err == nil {
			set = s
		}
	}
	dis := &discovery.Discoverer{CT: x.d.CT, DNS: x.d.DNS, CDN: set, Guard: x.d.Guard, Now: time.Now}
	return dis.Discover(ctx, l, mode)
}

// monitoring assembles Stage 3's monitoring from the free check's pieces:
// the regions' probe-jobs queues, the resolver, the CDN ranges, the guard
// and the results bucket. Without probe queues it is off.
func monitoring(app *appenv.App, log *slog.Logger) *monitor.Deps {
	d := app.Deps
	if d.Probes == nil || d.Results == nil {
		return nil
	}
	disp := &monitor.Dispatcher{DB: d.DB,
		Send: func(ctx context.Context, region string, g probemsg.Group) error { return d.Probes.Send(ctx, region, g) },
		Resolve: func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", h)
		},
	}
	if d.Guard != nil {
		disp.CheckName, disp.CheckAddr = d.Guard.CheckName, d.Guard.CheckAddr
	}
	if d.Ref != nil {
		var cached cdnranges.Set
		var at time.Time
		disp.CDN = func(a netip.Addr) bool {
			if cached == nil || time.Since(at) > time.Hour {
				if s, err := d.Ref.CDN(context.Background()); err == nil {
					cached, at = s, time.Now()
				}
			}
			return cached != nil && cached.Lookup(a) != ""
		}
	}
	// Stage 5: the weekly MTC detection is planned once the probe hosts are
	// configured for it (PQR_MTC on the probe hosts; PQR_MTC_PLAN here).
	// The US stack defers to the EU stack's probes once replication runs
	// (PQR_DEFER_TO=eu): each host is probed by one stack.
	m := &monitor.Deps{DB: d.DB, Planner: &monitor.Planner{DB: d.DB, MTC: appenv.Get("PQR_MTC_PLAN") == "true", DeferTo: appenv.Get("PQR_DEFER_TO")},
		Dispatcher: disp,
		Ingester:   &monitor.Ingester{DB: d.DB, Get: d.Results.Get}, Log: log}
	if d.Metrics != nil {
		m.Metric = d.Metrics
	}
	return m
}
