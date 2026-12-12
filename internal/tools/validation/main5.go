package validation

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/paymanprime/rating_pqc/internal/tools/files"
)

const usageBacktest = `usage:
  admin backtest -as-of 2027-04-30 [-b 5000] [-synthetic] -out FILE [-notices FILE]
The back-test of method 1.1 on the portfolio frozen at the date (each buyer's
latest rating made on or before it, under its own profile). -notices writes
the notice list for "admin method11 notify". -synthetic runs on the
synthetic portfolio instead. Exit codes: 0 pass, 1 a signed zone lowers a
score, 2 usage, 3 error.`

// MainBacktest runs "admin backtest".
func MainBacktest(args []string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
	defer cancel()
	fs := flag.NewFlagSet("backtest", flag.ContinueOnError)
	asOfS := fs.String("as-of", "", "the frozen portfolio's date (UTC, end of day)")
	b := fs.Int("b", 5000, "bootstrap resamples")
	synthetic := fs.Bool("synthetic", false, "the synthetic portfolio only")
	out := fs.String("out", "-", "the report (Markdown)")
	notices := fs.String("notices", "", "the notice list (JSON)")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, usageBacktest)
		return 2
	}
	asOf, err := time.Parse("2006-01-02", *asOfS)
	if err != nil {
		fmt.Fprintln(os.Stderr, "-as-of must be a date such as 2027-04-30")
		return 2
	}
	asOf = asOf.Add(24*time.Hour - time.Nanosecond)
	var port []Rated
	syn := 0
	if *synthetic {
		port = Portfolio11(300, 2027, asOf)
		syn = len(port)
	} else {
		db, err := Opener(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
		defer db.Close()
		if port, err = FrozenPortfolio(ctx, db, asOf); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
	}
	r, err := Backtest(port, syn, *b)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	if err := files.Default.Write(ctx, *out, "text/markdown", []byte(r.Markdown())); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	if *notices != "" {
		body, _ := json.MarshalIndent(r.Notices, "", "  ")
		if err := files.Default.Write(ctx, *notices, "application/json", body); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
	}
	fmt.Fprintf(os.Stderr, "backtest: %d ratings, %d notices, zones lowered %d\n", r.Suppliers, len(r.Notices), r.Zone.Lowered)
	if !r.Pass() {
		return 1
	}
	return 0
}
