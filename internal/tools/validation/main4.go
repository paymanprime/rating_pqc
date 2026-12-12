package validation

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/internal/tools/files"
	"github.com/paymanprime/rating_pqc/score"
)

const usageV357 = `usage:
  admin v3 draw   -run NAME -seed S [-n 200]
  admin v3 report -run NAME -a GRADER -b GRADER [-seed 1] [-out FILE]
  admin v5 [-runs 1000] [-seed 2027] [-synthetic] [-method 1.0.0] [-out FILE]
  admin v7 -snapshot FILE [-method 1.0.0] [-out FILE]
A V3 grader is "queue" (the original grade) or a signer's actor, e.g. signer:c@pqr.example.
Exit codes: 0 pass (or done), 1 fail, 2 usage, 3 error.`

// MainV357 runs "admin v3 ...", "admin v5" and "admin v7".
func MainV357(cmd string, args []string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
	defer cancel()
	sub := ""
	if cmd == "v3" {
		if len(args) == 0 {
			fmt.Fprintln(os.Stderr, usageV357)
			return 2
		}
		sub, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(cmd+" "+sub, flag.ContinueOnError)
	run := fs.String("run", "", "the run's name")
	seedS := fs.String("seed", "", "seed")
	n := fs.Int("n", 200, "pairs to draw")
	a := fs.String("a", QueueGrader, "first grader")
	b := fs.String("b", "", "second grader")
	runs := fs.Int("runs", 1000, "perturbations")
	synthetic := fs.Bool("synthetic", false, "the synthetic portfolio only")
	method := fs.String("method", "1.0.0", "method version")
	snapshot := fs.String("snapshot", "", "a rating snapshot (JSON)")
	out := fs.String("out", "-", "where the output goes")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var seed uint64 = 2027
	if *seedS != "" {
		if _, err := fmt.Sscan(*seedS, &seed); err != nil && cmd != "v3" {
			fmt.Fprintln(os.Stderr, "-seed must be a number")
			return 2
		}
	}
	m, err := score.LookupMethod(*method)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	p, err := score.LookupProfile(score.DefaultProfile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	code, err := func() (int, error) {
		switch cmd + " " + sub {
		case "v3 draw":
			if *run == "" || *seedS == "" {
				return 2, errors.New("draw needs -run and -seed")
			}
			db, err := Opener(ctx)
			if err != nil {
				return 3, err
			}
			defer db.Close()
			alloc, err := DrawV3(ctx, db, evidence.Default(), *run, *seedS, *n)
			if err != nil {
				return 3, err
			}
			b, _ := json.MarshalIndent(alloc, "", "  ")
			fmt.Printf("v3: drew %d pairs for run %s, by stratum:\n%s\n", *n, *run, b)
			return 0, nil
		case "v3 report":
			if *run == "" || *b == "" {
				return 2, errors.New("report needs -run, -a and -b")
			}
			db, err := Opener(ctx)
			if err != nil {
				return 3, err
			}
			defer db.Close()
			r, err := ReportV3(ctx, db, *run, *a, *b, seed)
			if err != nil {
				return 3, err
			}
			if err := files.Default.Write(ctx, *out, "text/markdown", []byte(r.Markdown())); err != nil {
				return 3, err
			}
			if !r.Pass {
				return 1, nil
			}
			return 0, nil
		case "v5 ":
			asOf := Now().UTC()
			var snaps []score.Snapshot
			if !*synthetic {
				db, err := Opener(ctx)
				if err != nil {
					return 3, err
				}
				defer db.Close()
				if snaps, err = Portfolio(ctx, db); err != nil {
					return 3, err
				}
			}
			syn := 0
			if len(snaps) < 100 {
				extra := Synthetic(300, seed, asOf)
				snaps, syn = append(snaps, extra...), len(extra)
			}
			r, err := RunV5(snaps, syn, p, m, *runs, seed)
			if err != nil {
				return 3, err
			}
			if err := files.Default.Write(ctx, *out, "text/markdown", []byte(r.Markdown())); err != nil {
				return 3, err
			}
			if !r.Pass {
				return 1, nil
			}
			return 0, nil
		case "v7 ":
			var s score.Snapshot
			if err := files.Default.ReadJSON(ctx, *snapshot, &s); err != nil {
				return 2, err
			}
			r, err := RunV7(s, p, m)
			if err != nil {
				return 3, err
			}
			if err := files.Default.Write(ctx, *out, "text/markdown", []byte(r.Markdown())); err != nil {
				return 3, err
			}
			if !r.Pass {
				return 1, nil
			}
			return 0, nil
		}
		return 2, fmt.Errorf("unknown command %s %s", cmd, sub)
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, cmd+":", err)
		if code == 2 {
			fmt.Fprintln(os.Stderr, usageV357)
		}
	}
	return code
}
