package validation

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/tools/files"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/store"
)

const usageV2 = `usage:
  admin v2 draw  -run NAME -tenants ID,ID [-seed S] [-high 150 -medium 100 -low 50] -out FILE
  admin v2 sheet -sample FILE -labeller C|M [-format html|csv] -out FILE
  admin v2 score -sample FILE -a FILE -b FILE [-agreed FILE] [-out FILE]
Files: a local path, "-", or s3:` + files.Prefix + `... (see internal/tools/files).
Exit codes: 0 pass (or done), 1 fail or not yet, 2 usage, 3 error.`

const usageV4 = `usage:
  admin v4 setup   -run NAME -tenant ID -start 2027-01-21T00:00:00Z [-seed S] [-endpoints 300] [-suppliers 60] [-dry-run] -out FILE
  admin v4 analyse -set FILE [-explained FILE] [-out FILE]
-explained is a CSV of supplier,explanation for suppliers whose scores span 2 points or more.
Exit codes: 0 pass (or done), 1 fail or not yet, 2 usage, 3 error.`

// Opener connects to the database as pqr_app, so the tools read what the
// worker reads, through the same policies: a snapshot for V4 is built as
// the buyer's system principal and holds only the answers released to that
// buyer. Tests replace it.
var Opener = func(ctx context.Context) (*sql.DB, error) {
	dsn, err := appenv.AppRoleDSN()
	if err != nil {
		return nil, err
	}
	return store.Open(ctx, dsn)
}

// Now is the clock; tests replace it.
var Now = time.Now

// MainV2 runs "admin v2 ...".
func MainV2(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usageV2)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	fs := flag.NewFlagSet("v2 "+args[0], flag.ContinueOnError)
	run := fs.String("run", "", "the run's name")
	tenants := fs.String("tenants", "", "the design partners' tenant IDs, comma-separated")
	seed := fs.String("seed", "", "seed for the draw (default: the run's name)")
	high := fs.Int("high", V2Want["own"], "high-confidence attributions to draw")
	medium := fs.Int("medium", V2Want["alias"], "medium-confidence attributions to draw")
	low := fs.Int("low", V2Want["shared"], "low-confidence attributions to draw")
	sample := fs.String("sample", "", "the drawn sample")
	labeller := fs.String("labeller", "", "who labels this sheet")
	format := fs.String("format", "html", "html or csv")
	a := fs.String("a", "", "the first labeller's completed sheet")
	b := fs.String("b", "", "the second labeller's completed sheet")
	agreed := fs.String("agreed", "", "the settled labels of the disagreements, each with a note")
	out := fs.String("out", "-", "where the output goes")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	code, err := func() (int, error) {
		switch args[0] {
		case "draw":
			if *run == "" || *tenants == "" {
				return 2, errors.New("draw needs -run and -tenants")
			}
			if *seed == "" {
				*seed = *run
			}
			db, err := Opener(ctx)
			if err != nil {
				return 3, err
			}
			defer db.Close()
			s, err := DrawV2(ctx, db, *run, *seed, splitList(*tenants), map[string]int{"own": *high, "alias": *medium, "shared": *low}, Now())
			if err != nil {
				return 3, err
			}
			for _, w := range s.Short() {
				fmt.Fprintln(os.Stderr, "v2: fewer attributions than wanted:", w)
			}
			return 0, files.Default.WriteJSON(ctx, *out, s)
		case "sheet":
			if *labeller == "" {
				return 2, errors.New("sheet needs -labeller")
			}
			s, err := readSample(ctx, *sample)
			if err != nil {
				return 3, err
			}
			if *format == "csv" {
				return 0, files.Default.Write(ctx, *out, "text/csv", SheetCSV(s, *labeller))
			}
			page, err := SheetHTML(s, *labeller)
			if err != nil {
				return 3, err
			}
			return 0, files.Default.Write(ctx, *out, "text/html; charset=utf-8", page)
		case "score":
			s, err := readSample(ctx, *sample)
			if err != nil {
				return 3, err
			}
			la, err := readLabels(ctx, *a, s, false)
			if err != nil {
				return 3, err
			}
			lb, err := readLabels(ctx, *b, s, false)
			if err != nil {
				return 3, err
			}
			lg := map[string]Label{}
			if *agreed != "" {
				if lg, err = readLabels(ctx, *agreed, s, true); err != nil {
					return 3, err
				}
			}
			rep := ScoreV2(s, la, lb, lg)
			if err := files.Default.Write(ctx, *out, "text/markdown", []byte(rep.Markdown(s))); err != nil {
				return 3, err
			}
			if !rep.Pass {
				return 1, nil
			}
			return 0, nil
		}
		return 2, fmt.Errorf("unknown subcommand %q", args[0])
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, "v2:", err)
		if code == 2 {
			fmt.Fprintln(os.Stderr, usageV2)
		}
	}
	return code
}

// MainV4 runs "admin v4 ...".
func MainV4(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usageV4)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
	defer cancel()
	fs := flag.NewFlagSet("v4 "+args[0], flag.ContinueOnError)
	run := fs.String("run", "", "the run's name")
	tenant := fs.String("tenant", "", "the design partner whose suppliers are used")
	start := fs.String("start", "", "when round 1 starts (RFC 3339)")
	seed := fs.String("seed", "", "seed for choosing suppliers (default: the run's name)")
	endpoints := fs.Int("endpoints", 300, "endpoints wanted")
	suppliers := fs.Int("suppliers", 60, "at most this many suppliers")
	dry := fs.Bool("dry-run", false, "choose and freeze, but write no jobs")
	setFile := fs.String("set", "", "the set written by setup")
	explained := fs.String("explained", "", "CSV of supplier,explanation")
	out := fs.String("out", "-", "where the output goes")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	code, err := func() (int, error) {
		switch args[0] {
		case "setup":
			if *run == "" || *tenant == "" || *start == "" {
				return 2, errors.New("setup needs -run, -tenant and -start")
			}
			t0, err := time.Parse(time.RFC3339, *start)
			if err != nil {
				return 2, err
			}
			if !*dry && !t0.After(Now()) {
				return 2, errors.New("-start must be in the future")
			}
			if *seed == "" {
				*seed = *run
			}
			db, err := Opener(ctx)
			if err != nil {
				return 3, err
			}
			defer db.Close()
			set, err := SetupV4(ctx, db, evidence.Default(), *run, *seed, *tenant, t0, *endpoints, *suppliers, *dry, Now())
			if err != nil {
				return 3, err
			}
			fmt.Fprintf(os.Stderr, "v4: %d suppliers, %d endpoints, %d jobs written\n", len(set.Suppliers), set.Endpoints, set.Jobs)
			return 0, files.Default.WriteJSON(ctx, *out, set)
		case "analyse", "analyze":
			var set V4Set
			if err := files.Default.ReadJSON(ctx, *setFile, &set); err != nil {
				return 3, err
			}
			if end := set.Start.Add(time.Duration(set.Rounds) * 8 * time.Hour); Now().Before(end) {
				fmt.Fprintf(os.Stderr, "v4: the run ends %s; rounds after now have no observations yet\n", end.Format(time.RFC3339))
			}
			ex := map[string]string{}
			if *explained != "" {
				b, err := files.Default.Read(ctx, *explained)
				if err != nil {
					return 3, err
				}
				rows, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
				if err != nil {
					return 3, err
				}
				for _, r := range rows {
					if len(r) >= 2 && r[0] != "supplier" {
						ex[strings.TrimSpace(r[0])] = r[1]
					}
				}
			}
			db, err := Opener(ctx)
			if err != nil {
				return 3, err
			}
			defer db.Close()
			rep, err := AnalyseV4(ctx, db, &set, score.Method09(), ex)
			if err != nil {
				return 3, err
			}
			if err := files.Default.Write(ctx, *out, "text/markdown", []byte(rep.Markdown(&set))); err != nil {
				return 3, err
			}
			if !rep.Pass {
				return 1, nil
			}
			return 0, nil
		}
		return 2, fmt.Errorf("unknown subcommand %q", args[0])
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, "v4:", err)
		if code == 2 {
			fmt.Fprintln(os.Stderr, usageV4)
		}
	}
	return code
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func readSample(ctx context.Context, name string) (*V2Sample, error) {
	var s V2Sample
	if err := files.Default.ReadJSON(ctx, name, &s); err != nil {
		return nil, err
	}
	if len(s.Items) == 0 {
		return nil, fmt.Errorf("validation: %s has no items", name)
	}
	return &s, nil
}

func readLabels(ctx context.Context, name string, s *V2Sample, partial bool) (map[string]Label, error) {
	b, err := files.Default.Read(ctx, name)
	if err != nil {
		return nil, err
	}
	l, err := ReadLabels(bytes.NewReader(b), s, partial)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return l, nil
}
