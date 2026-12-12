// Command convert runs in the sandbox account (Stage 3 plan, "Uploads"). It
// reads the quarantine bucket's events from a queue in the sandbox account,
// converts each upload to page images and text (package convert), writes
// them to the converted bucket the application reads, and sends its report
// to the application's results queue. Its subnets have no route out; it
// reaches S3, SQS, KMS and CloudWatch Logs only through VPC endpoints.
//
//	convert            run
//	convert netcheck   exit 0 only if nothing outside the sandbox is reachable (U-03)
//
// Environment: AWS_REGION, PQR_CONVERT_QUEUE (the sandbox's event queue),
// PQR_QUARANTINE_BUCKET, PQR_CONVERTED_BUCKET, PQR_CONVERTED_KMS_KEY,
// PQR_CONVERSION_RESULTS_QUEUE (in the application account); PQR_SOFFICE,
// LibreOffice's soffice, turns on Word, Excel and PowerPoint conversion.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/paymanprime/rating_pqc/convert"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == convert.LimitArg {
		err := convert.Limit(os.Args[2:])
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if len(os.Args) > 1 && os.Args[1] == "netcheck" {
		if err := convert.NetCheck(context.Background(), 5*time.Second); err != nil {
			log.Error("netcheck failed", "err", err)
			os.Exit(1)
		}
		log.Info("netcheck passed: nothing outside the sandbox answered")
		return
	}
	if err := run(log); err != nil {
		log.Error("convert stopped", "err", err)
		os.Exit(1)
	}
}

func env(k string) string { return strings.TrimSpace(os.Getenv(k)) }

func run(log *slog.Logger) error {
	var missing []string
	for _, k := range []string{"AWS_REGION", "PQR_CONVERT_QUEUE", "PQR_QUARANTINE_BUCKET", "PQR_CONVERTED_BUCKET", "PQR_CONVERSION_RESULTS_QUEUE"} {
		if env(k) == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return errors.New("not set: " + strings.Join(missing, ", "))
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	c := awsapi.NewClient(env("AWS_REGION"))
	queue, converted, results := env("PQR_CONVERT_QUEUE"), env("PQR_CONVERTED_BUCKET"), env("PQR_CONVERSION_RESULTS_QUEUE")
	s := &convert.Service{
		Quarantine: env("PQR_QUARANTINE_BUCKET"),
		Get:        c.GetObject,
		Put: func(ctx context.Context, key, ct string, body []byte) error {
			return c.PutObjectWith(ctx, converted, key, ct, body, awsapi.PutOptions{KMSKeyID: env("PQR_CONVERTED_KMS_KEY")})
		},
		Report: func(ctx context.Context, body string) error {
			_, err := c.SendMessage(ctx, results, body)
			return err
		},
		Options: convert.Options{TempDir: os.TempDir(), Soffice: env("PQR_SOFFICE")},
	}
	log.Info("converting", "queue", queue)
	for ctx.Err() == nil {
		// One message at a time: each conversion has the task's memory to itself.
		msgs, err := c.ReceiveMessages(ctx, queue, 1, 20*time.Second, 10*time.Minute)
		if err != nil {
			if ctx.Err() == nil {
				log.Error("receive", "err", err)
				time.Sleep(5 * time.Second)
			}
			continue
		}
		for _, m := range msgs {
			objs, err := convert.ParseEvent([]byte(m.Body))
			if err != nil {
				log.Warn("unreadable event; dropped", "err", err)
			}
			ok := true
			for _, o := range objs {
				start := time.Now()
				if err := s.Handle(ctx, o); err != nil {
					log.Error("conversion", "artefact", o.Artefact, "err", err)
					ok = false
					continue
				}
				log.Info("converted", "artefact", o.Artefact, "ms", time.Since(start).Milliseconds())
			}
			if ok {
				if err := c.DeleteMessage(ctx, queue, m.ReceiptHandle); err != nil {
					log.Error("delete", "err", err)
				}
			}
		}
	}
	return nil
}
