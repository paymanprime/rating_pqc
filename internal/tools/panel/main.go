package panel

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/discovery/normalise"
	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/internal/tools/files"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
)

// Main runs "admin panel SUBCOMMAND". Exit codes: 0 pass, 1 the candidate is
// blocked or an error, 2 usage, 3 borderline (a third run decides).
func Main(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	var err error
	code := 0
	switch args[0] {
	case "id":
		fmt.Println(NewRunID())
	case "candidates":
		err = candidates(args[1:])
	case "run":
		err = run(args[1:])
	case "collect":
		err = collect(args[1:])
	case "build":
		err = build(args[1:])
	case "compare":
		code, err = compare(args[1:])
	default:
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "panel:", err)
		return 1
	}
	return code
}

// Files: "-" is standard input or output, "s3:results-shadow/admin/..." the
// results bucket, an https URL a download (read only), anything else a local
// path. See internal/tools/files.
const usage = `admin panel id                       (prints a new run ID)
admin panel candidates -tranco https://tranco-list.eu/top-1m.csv.zip [-top 2000] [-low 3000] [-seed N] [-exclude FILE] [-exclude-requested=true] -out candidates.json
admin panel run -hosts FILE -runs ID:production|candidate[:r0|r0.1][:v1],... -region R [-spread 24h] [-gap 2m]
admin panel collect -run ID [-v1] -region R -out run.json
admin panel build -candidates candidates.json -screen run.json [-exclude FILE] [-seed N] -out panel.json
admin panel compare -aa1 F -aa2 F -a F -b F [-explained F] [-first-use -c2 F] -title T -out record.md`

func candidates(args []string) error {
	fs := flag.NewFlagSet("candidates", flag.ExitOnError)
	tranco := fs.String("tranco", "", "Tranco list, rank,domain")
	top := fs.Int("top", 2000, "candidates from the top of the list, for the 300 top TLS 1.3 hosts")
	low := fs.Int("low", 3000, "candidates sampled from ranks 10,000 to 100,000, for the 200 stratified hosts")
	seed := fs.Uint64("seed", uint64(time.Now().UnixNano()), "sampling seed (record it)")
	exclude := fs.String("exclude", "", "more domains never to include, one per line")
	requested := fs.Bool("exclude-requested", true, "leave out every domain anyone has asked us to check (read from the database)")
	out := fs.String("out", "", "output")
	_ = fs.Parse(args)
	list, err := files.Default.Read(context.Background(), *tranco)
	if err != nil {
		return err
	}
	ex, err := readSet(*exclude)
	if err != nil {
		return err
	}
	if *requested {
		n, err := excludeRequested(ex)
		if err != nil {
			return fmt.Errorf("reading requested domains (or pass -exclude-requested=false): %w", err)
		}
		fmt.Fprintf(os.Stderr, "%d requested domains left out\n", n)
	}
	r := csv.NewReader(bytes.NewReader(list))
	r.FieldsPerRecord = -1 // a ragged row is skipped, not fatal
	var head, pool []Ranked
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if len(rec) < 2 {
			continue
		}
		rank, err := strconv.Atoi(rec[0])
		if err != nil || Requested(rec[1], ex) {
			continue
		}
		switch {
		case rank <= *top:
			head = append(head, Ranked{rec[1], rank})
		case rank >= 10000 && rank <= 100000:
			pool = append(pool, Ranked{rec[1], rank})
		}
	}
	rng := rand.New(rand.NewPCG(*seed, ^*seed))
	rng.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
	if len(pool) > *low {
		pool = pool[:*low]
	}
	fmt.Printf("%d candidates (%d top, %d sampled), seed %d\n", len(head)+len(pool), len(head), len(pool), *seed)
	return writeJSON(*out, append(head, pool...))
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	hostsFile := fs.String("hosts", "", "panel.json, candidates.json, or one host per line")
	runsArg := fs.String("runs", "", "runs to interleave: ID:production|candidate[:r0|r0.1][:v1]")
	region := fs.String("region", "", "probe region")
	spread := fs.Duration("spread", 24*time.Hour, "spread the hosts over this long")
	gap := fs.Duration("gap", 2*time.Minute, "between one host's runs")
	requested := fs.Bool("exclude-requested", true, "skip hosts whose domain someone has asked us to check since the panel was built")
	_ = fs.Parse(args)
	hosts, err := readHosts(*hostsFile)
	if err != nil {
		return err
	}
	if *requested {
		ex := map[string]bool{}
		if _, err := excludeRequested(ex); err != nil {
			return fmt.Errorf("reading requested domains (or pass -exclude-requested=false): %w", err)
		}
		var kept []string
		for _, h := range hosts {
			if Requested(h, ex) {
				fmt.Fprintf(os.Stderr, "skipped %s: requested in a check; replace it from its stratum\n", h)
				continue
			}
			kept = append(kept, h)
		}
		hosts = kept
	}
	prod, err := queues("PQR_PROBE_QUEUES")
	if err != nil {
		return err
	}
	cand, _ := queues("PQR_CANDIDATE_QUEUES")
	var runs []Shadow
	for _, spec := range strings.Split(*runsArg, ",") {
		parts := strings.Split(spec, ":")
		if len(parts) < 2 {
			return fmt.Errorf("-runs %q", spec)
		}
		if !ValidRunID(parts[0]) {
			return fmt.Errorf("-runs %q: run IDs come from \"admin panel id\"", spec)
		}
		s := Shadow{RunID: parts[0], ProbeSet: probemsg.ProbeSetR01}
		switch parts[1] {
		case "production":
			s.Sender = prod
		case "candidate":
			if cand == nil {
				return errors.New("PQR_CANDIDATE_QUEUES is not set")
			}
			s.Sender = cand
		default:
			return fmt.Errorf("-runs %q: production or candidate", spec)
		}
		for _, p := range parts[2:] {
			switch p {
			case probemsg.ProbeSetR0, probemsg.ProbeSetR01:
				s.ProbeSet = p
			case "v1":
				s.V1 = true
			default:
				return fmt.Errorf("-runs %q: %q", spec, p)
			}
		}
		runs = append(runs, s)
	}
	resolver := &net.Resolver{}
	resolve := func(ctx context.Context, h string) ([]netip.Addr, error) { return resolver.LookupNetIP(ctx, "ip4", h) }
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx := context.Background()
	return Send(ctx, hosts, runs, *region, resolve, *spread, *gap, time.Sleep, func(f string, a ...any) { log.Warn(fmt.Sprintf(f, a...)) })
}

func queues(env string) (*appenv.Queues, error) {
	v := appenv.Get(env)
	if v == "" {
		return nil, fmt.Errorf("%s is not set", env)
	}
	var urls map[string]string
	if err := json.Unmarshal([]byte(v), &urls); err != nil {
		return nil, fmt.Errorf("%s: %w", env, err)
	}
	return &appenv.Queues{URLs: urls}, nil
}

func collect(args []string) error {
	fs := flag.NewFlagSet("collect", flag.ExitOnError)
	id := fs.String("run", "", "run ID")
	v1 := fs.Bool("v1", false, "the run used version 1 groups (results under results/)")
	region := fs.String("region", "", "probe region")
	out := fs.String("out", "", "output")
	_ = fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	a, err := appenv.Load(ctx, slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if err != nil {
		return err
	}
	snap, _, err := a.Deps.Ref.RootStore(ctx)
	if err != nil {
		return fmt.Errorf("root store: %w", err)
	}
	anchors := classify.FromStore(snap.Anchors)
	bucket := appenv.Get("PQR_RESULTS_BUCKET")
	c := awsapi.NewClient(appenv.Get("AWS_REGION"))
	keys, err := c.ListObjects(ctx, bucket, ResultPrefix(Shadow{RunID: *id, V1: *v1}, *region))
	if err != nil {
		return err
	}
	r := Run{}
	for _, k := range keys {
		b, err := c.GetObject(ctx, bucket, k)
		if err != nil {
			return err
		}
		var res probemsg.Result
		if err := json.Unmarshal(b, &res); err != nil {
			return fmt.Errorf("%s: %w", k, err)
		}
		r.Merge(FromResult(res, anchors, res.FinishedAt))
	}
	fmt.Printf("%d results, %d hosts, root store %s\n", len(keys), len(r), snap.Commit)
	return writeJSON(*out, r)
}

func build(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	cands := fs.String("candidates", "", "candidates.json")
	screen := fs.String("screen", "", "the screening run, from collect")
	exclude := fs.String("exclude", "", "hosts never to include")
	seed := fs.Uint64("seed", uint64(time.Now().UnixNano()), "sampling seed (record it)")
	out := fs.String("out", "", "panel.json")
	_ = fs.Parse(args)
	var cs []Ranked
	var sr Run
	if err := readJSON(*cands, &cs); err != nil {
		return err
	}
	if err := readJSON(*screen, &sr); err != nil {
		return err
	}
	ex, err := readSet(*exclude)
	if err != nil {
		return err
	}
	m := Build(cs, sr, ex, *seed)
	fmt.Printf("%d members, seed %d\n", len(m), *seed)
	return writeJSON(*out, m)
}

type explanation struct {
	Field, From, To, Explanation string
}

func compare(args []string) (int, error) {
	fs := flag.NewFlagSet("compare", flag.ExitOnError)
	aa1, aa2 := fs.String("aa1", "", "A/A run 1"), fs.String("aa2", "", "A/A run 2")
	a, b := fs.String("a", "", "A/B: production"), fs.String("b", "", "A/B: candidate")
	c2 := fs.String("c2", "", "first use: the candidate's second run")
	firstUse := fs.Bool("first-use", false, "R0 against R0.1: shared fields against R0, new fields against the candidate's own second run")
	explained := fs.String("explained", "", "C's explanations: JSON list of {Field, From, To, Explanation}")
	title := fs.String("title", "Regression panel", "release record title")
	out := fs.String("out", "", "release record (Markdown)")
	_ = fs.Parse(args)
	runs := map[string]*Run{}
	for name, p := range map[string]string{"aa1": *aa1, "aa2": *aa2, "a": *a, "b": *b, "c2": *c2} {
		if p == "" {
			continue
		}
		r := Run{}
		if err := readJSON(p, &r); err != nil {
			return 1, err
		}
		runs[name] = &r
	}
	for _, n := range []string{"aa1", "aa2", "a", "b"} {
		if runs[n] == nil {
			return 2, fmt.Errorf("-%s is required", n)
		}
	}
	ex := map[Transition]string{}
	if *explained != "" {
		var es []explanation
		if err := readJSON(*explained, &es); err != nil {
			return 1, err
		}
		for _, e := range es {
			ex[Transition{e.Field, e.From, e.To}] = e.Explanation
		}
	}
	var rec string
	var blocked, borderline bool
	if *firstUse {
		if runs["c2"] == nil {
			return 2, errors.New("-first-use needs -c2")
		}
		f := DecideFirstUse(*runs["aa1"], *runs["aa2"], *runs["a"], *runs["b"], *runs["c2"], ex)
		rec = f.Shared.Record(*title+": shared fields against R0") + fmt.Sprintf(
			"\n## %s: new fields, the candidate against itself\n\n- Differences: %d of %d (%.2f%%) against an allowance of %.2f%% (R0's A/A rate plus 0.5 points): %s.\n- Rule 2: %d transition(s) on %d or more endpoints: %s.\n",
			*title, len(f.NewDiffs), f.NewObservations, 100*f.NewRate, 100*f.AllowedRate, blocks(f.NewRule1Blocked), len(f.NewRepeats), RepeatThreshold, blocks(f.NewRule2Blocked))
		blocked, borderline = f.Blocked, f.Borderline
	} else {
		d := Decide(*runs["aa1"], *runs["aa2"], *runs["a"], *runs["b"], Fields, ex)
		rec, blocked, borderline = d.Record(*title), d.Blocked, d.Borderline
	}
	if err := files.Default.Write(context.Background(), *out, "text/markdown", []byte(rec)); err != nil {
		return 1, err
	}
	if *out != "" && *out != "-" {
		fmt.Print(rec) // the record also goes to the task's log
	}
	switch {
	case blocked:
		fmt.Println("the candidate is blocked; see", *out)
		return 1, nil
	case borderline:
		fmt.Println("borderline: run a third time; see", *out)
		return 3, nil
	}
	fmt.Println("the panel passes; see", *out)
	return 0, nil
}

// Requested reports whether host, or its registrable domain, is in ex.
func Requested(host string, ex map[string]bool) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if ex[h] {
		return true
	}
	d, err := normalise.PSL(h)
	return err == nil && ex[d]
}

// excludeRequested adds every domain in a check, ours or a requester's, to
// ex: the panel never contains customers' domains or anything a user
// entered (Stage 2 plan, "The regression panel").
func excludeRequested(ex map[string]bool) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	a, err := appenv.Load(ctx, slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if err != nil {
		return 0, err
	}
	defer a.Close()
	rows, err := a.Deps.DB.QueryContext(ctx, `SELECT DISTINCT lower(domain) FROM check_line WHERE domain IS NOT NULL
		UNION SELECT DISTINCT lower(name) FROM check_line`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return n, err
		}
		if !ex[d] {
			ex[d] = true
			n++
		}
	}
	return n, rows.Err()
}

func readHosts(path string) ([]string, error) {
	b, err := files.Default.Read(context.Background(), path)
	if err != nil {
		return nil, err
	}
	var ms []Member
	if json.Unmarshal(b, &ms) == nil && len(ms) > 0 && ms[0].Host != "" {
		hs := make([]string, len(ms))
		for i, m := range ms {
			hs[i] = m.Host
		}
		return hs, nil
	}
	var rs []Ranked
	if json.Unmarshal(b, &rs) == nil && len(rs) > 0 && rs[0].Host != "" {
		hs := make([]string, len(rs))
		for i, r := range rs {
			hs[i] = r.Host
		}
		return hs, nil
	}
	var hs []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			hs = append(hs, l)
		}
	}
	return hs, nil
}

func readSet(path string) (map[string]bool, error) {
	out := map[string]bool{}
	if path == "" {
		return out, nil
	}
	hs, err := readHosts(path)
	for _, h := range hs {
		out[strings.ToLower(h)] = true
	}
	return out, err
}

func readJSON(path string, v any) error { return files.Default.ReadJSON(context.Background(), path, v) }

func writeJSON(path string, v any) error {
	return files.Default.WriteJSON(context.Background(), path, v)
}
