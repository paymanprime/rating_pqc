package validation

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/tools/files"
)

const usageV6 = `usage:
  admin v6 hosts   -out FILE                                         the monitored suppliers' browser-facing hosts, for a check
  admin v6 freeze  -checks ID,ID [-monitored ID,ID] -seed S -out FILE   freeze the population; prints the SHA-256 to publish
  admin v6 run     -frozen FILE -region NAME [-chrome PATH] [-min-chrome 164] -out FILE
  admin v6 analyse -frozen FILE -results FILE,FILE -out FILE
  admin v6 dated   [-chrome PATH] -expect FILE [-out FILE]         Stage 5's weekly check: each dated rule's lab chain in stable Chrome
Exit codes: 0 done, 1 a measure misses 95% (dated: Chrome changed what it does with a rule's chain), 2 usage, 3 error.`

// MainV6 runs "admin v6 ...".
func MainV6(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usageV6)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Hour)
	defer cancel()
	fs := flag.NewFlagSet("v6 "+args[0], flag.ContinueOnError)
	checks := fs.String("checks", "", "free checks, comma-separated")
	monitored := fs.String("monitored", "", "of those, the checks of the monitored suppliers' hosts")
	seed := fs.String("seed", "", "seed for the control sample")
	frozen := fs.String("frozen", "", "the frozen population")
	region := fs.String("region", "", "this run's region")
	chrome := fs.String("chrome", "google-chrome", "Chrome's path")
	minChrome := fs.Int("min-chrome", V6MinChrome, "the oldest Chrome allowed (lower only for the dry run on lab chains)")
	results := fs.String("results", "", "result files, comma-separated")
	expectFile := fs.String("expect", "", "what Chrome was last seen to do with each dated rule's chain")
	out := fs.String("out", "-", "where the output goes")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	code, err := func() (int, error) {
		switch args[0] {
		case "hosts":
			db, err := Opener(ctx)
			if err != nil {
				return 3, err
			}
			defer db.Close()
			hs, err := MonitoredHosts(ctx, db)
			if err != nil {
				return 3, err
			}
			return 0, files.Default.Write(ctx, *out, "text/plain", []byte(strings.Join(hs, "\n")+"\n"))
		case "dated":
			var expect DatedExpect
			if *expectFile != "" {
				b, err := os.ReadFile(*expectFile)
				if err != nil {
					return 3, err
				}
				if expect, err = LoadDatedExpect(b); err != nil {
					return 3, err
				}
			}
			rs, err := RunDated(ctx, *chrome, expect, Now())
			if err != nil {
				return 3, err
			}
			changed := false
			for _, r := range rs {
				switch {
				case r.Changed:
					changed = true
					fmt.Printf("CHANGED %s (%s its date): Chrome %s the affected chain; it %s before. Review the profiles' dated rule before it reaches a rating.\n",
						r.Rule, r.Phase, r.Affected, r.Expected)
				case r.Expected == "":
					fmt.Printf("RECORD %s (%s its date): Chrome %s the affected chain; add it to the expectations\n", r.Rule, r.Phase, r.Affected)
				default:
					fmt.Printf("same %s (%s its date): Chrome %s the affected chain, as before\n", r.Rule, r.Phase, r.Affected)
				}
			}
			b, _ := json.MarshalIndent(rs, "", "  ")
			if err := files.Default.Write(ctx, *out, "application/json", append(b, '\n')); err != nil {
				return 3, err
			}
			if changed {
				return 1, nil
			}
			return 0, nil
		case "freeze":
			if *checks == "" || *seed == "" {
				return 2, errors.New("freeze needs -checks and -seed")
			}
			mon := map[string]bool{}
			for _, c := range splitList(*monitored) {
				mon[c] = true
			}
			db, err := Opener(ctx)
			if err != nil {
				return 3, err
			}
			defer db.Close()
			f, err := FreezeV6(ctx, db, splitList(*checks), mon, *seed, Now())
			if err != nil {
				return 3, err
			}
			b := f.FrozenBytes()
			if err := files.Default.Write(ctx, *out, "application/json", b); err != nil {
				return 3, err
			}
			fmt.Fprintf(os.Stderr, "v6: %d endpoints frozen; publish this SHA-256 with the protocol: %s\n", len(f.Endpoints), Digest(b))
			return 0, nil
		case "run":
			if *frozen == "" || *region == "" {
				return 2, errors.New("run needs -frozen and -region")
			}
			var f V6Frozen
			if err := files.Default.ReadJSON(ctx, *frozen, &f); err != nil {
				return 3, err
			}
			app, err := appenv.Load(ctx, slog.New(slog.NewTextHandler(os.Stderr, nil)))
			if err != nil {
				return 3, err
			}
			defer app.Close()
			snap, _, err := app.Deps.Ref.RootStore(ctx)
			if err != nil {
				return 3, err
			}
			anchors := classify.FromStore(snap.Anchors)
			c, err := StartChrome(ctx, *chrome, false)
			if err != nil {
				return 3, err
			}
			defer c.Close()
			product, err := CheckChrome(ctx, c, *minChrome)
			if err != nil {
				return 2, err
			}
			r := &V6Runner{Chrome: c, Product: product, Region: *region,
				Classify: func(_ context.Context, host string, chain []*x509.Certificate) string {
					in := classify.EndpointInput{Host: host, Now: time.Now(), Anchors: anchors,
						Obs: []classify.Observation{{Probe: "P1a", Region: *region, Addr: netip.IPv4Unspecified(), Outcome: "ok", Chain: chain}}}
					return classify.ClassifyEndpoint(in, classify.ChromeP256).Class.String()
				}}
			var res []V6Result
			for i, ep := range f.Endpoints {
				res = append(res, r.One(ctx, ep))
				if (i+1)%50 == 0 {
					fmt.Fprintf(os.Stderr, "v6: %d of %d\n", i+1, len(f.Endpoints))
				}
			}
			return 0, files.Default.WriteJSON(ctx, *out, res)
		case "analyse", "analyze":
			var f V6Frozen
			if err := files.Default.ReadJSON(ctx, *frozen, &f); err != nil {
				return 3, err
			}
			var all []V6Result
			regions := map[string]bool{}
			for _, name := range splitList(*results) {
				var rs []V6Result
				if err := files.Default.ReadJSON(ctx, name, &rs); err != nil {
					return 3, err
				}
				for _, x := range rs {
					regions[x.Region] = true
				}
				all = append(all, rs...)
			}
			var b strings.Builder
			fmt.Fprintf(&b, "# V6: the 15 March test\n\nPopulation frozen %s (SHA-256 %s): %d endpoints.\n\n", f.Frozen.Format(time.RFC3339),
				Digest(f.FrozenBytes()), len(f.Endpoints))
			code := 0
			for _, reg := range sortedKeysB(regions) {
				r := AnalyseV6(&f, all, reg)
				b.WriteString(r.Markdown() + "\n")
				if r.Precision.P < 0.95 || r.Recall.P < 0.95 {
					code = 1
				}
			}
			return code, files.Default.Write(ctx, *out, "text/markdown", []byte(b.String()))
		}
		return 2, fmt.Errorf("unknown subcommand %q", args[0])
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, "v6:", err)
		if code == 2 {
			fmt.Fprintln(os.Stderr, usageV6)
		}
	}
	return code
}

func sortedKeysB(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
