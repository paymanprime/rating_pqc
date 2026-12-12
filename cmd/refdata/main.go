// Command refdata runs the daily reference-data jobs (06:00 UTC, scheduled
// Fargate task) and the checks around them.
//
//	refdata run [-source all|chrome_root_store|ccadb|cdn_ranges] [-dir DIR]
//	refdata reproduce -source SOURCE -sha SHA256 [-dir DIR]
//	refdata show -source SOURCE [-dir DIR]
//
// Without -dir the store is the bucket named by REFDATA_BUCKET.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/refdata"
)

type s3Store struct {
	c      *awsapi.Client
	bucket string
}

func (s s3Store) Get(ctx context.Context, k string) ([]byte, error) {
	return s.c.GetObject(ctx, s.bucket, k)
}
func (s s3Store) Put(ctx context.Context, k, ct string, b []byte) error {
	return s.c.PutObject(ctx, s.bucket, k, ct, b)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: refdata run|reproduce|show [flags]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	source := fs.String("source", "all", "job to run")
	dir := fs.String("dir", "", "local store directory instead of S3")
	sha := fs.String("sha", "", "raw SHA-256 to reproduce")
	_ = fs.Parse(os.Args[2:])
	if err := run(os.Args[1], *source, *dir, *sha); err != nil {
		fmt.Fprintln(os.Stderr, "refdata:", err)
		os.Exit(1)
	}
}

func run(cmd, source, dir, sha string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	var store refdata.Store = refdata.DirStore{Dir: dir}
	var metrics refdata.Metrics
	if dir == "" {
		bucket := os.Getenv("REFDATA_BUCKET")
		if bucket == "" {
			return errors.New("set REFDATA_BUCKET or -dir")
		}
		c := awsapi.NewClient("")
		store, metrics = s3Store{c, bucket}, c
	}
	ua := os.Getenv("REFDATA_USER_AGENT")
	if ua == "" {
		ua = "pqr-refdata/1 (+https://scan.pqr.example/)"
	}
	jobs := map[string]refdata.Job{
		"chrome_root_store": refdata.ChromeRootStore{},
		"ccadb":             refdata.CCADB{Store: store},
		"cdn_ranges":        refdata.CDNRanges{},
	}
	order := []string{"chrome_root_store", "ccadb", "cdn_ranges"} // CCADB reads the root store copy in force
	switch cmd {
	case "run":
		r := &refdata.Runner{Store: store, Fetch: refdata.HTTPFetcher{UserAgent: ua}, Metrics: metrics, Log: log}
		var errs []error
		for _, name := range order {
			if source != "all" && source != name {
				continue
			}
			if _, err := r.Run(ctx, jobs[name]); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", name, err)) // the last good copy stays in force
			}
		}
		return errors.Join(errs...)
	case "reproduce":
		j, ok := jobs[source]
		if !ok || sha == "" {
			return errors.New("reproduce needs -source and -sha")
		}
		if err := refdata.Reproduce(ctx, store, j, sha); err != nil {
			return err
		}
		fmt.Printf("OK %s %s reproduces from its stored bytes\n", source, sha)
		return nil
	case "show":
		p, lg, err := refdata.LastGoodParsed(ctx, store, source)
		if err != nil || lg == nil {
			return fmt.Errorf("no good copy for %s (%v)", source, err)
		}
		fmt.Printf("%s: raw %s, upstream %q, fetched %s, %d bytes parsed\n", source, lg.RawSHA256, lg.UpstreamID, lg.FetchedAt.Format(time.RFC3339), len(p))
		if source == "ccadb" {
			var out refdata.IndexOutput
			if err := json.Unmarshal(p, &out); err == nil {
				for _, c := range out.CrossChecks {
					fmt.Printf("  %-5v %s: %s\n", c.Pass, c.Name, c.Detail)
				}
			}
		}
		return nil
	}
	return fmt.Errorf("unknown command %q", cmd)
}
