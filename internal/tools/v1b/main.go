package v1b

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/internal/tools/files"
)

// Phases of a run on the probe hosts.
const (
	PhaseFirst = "first" // every sampled host, from one region
	PhaseRerun = "rerun" // the disagreements, from both regions
)

// Where V1(b)'s files live in the results bucket. The admin task writes the
// inputs; the probe hosts read them and write their results, which the
// report renderer cannot read.
func InputKey(run, phase string) string {
	return "results-shadow/v1b-input/" + run + "/" + phase + ".json"
}

// ResultKey is one region's results for one phase.
func ResultKey(run, phase, region string) string {
	return "results-shadow/v1b/" + run + "/" + phase + "-" + region + ".json"
}

// RunAll probes the entries one after another: P1a, then s_client within
// seconds, from the same address. A stale deny list stops the run.
func RunAll(ctx context.Context, h *Harness, entries []Entry, logf func(string, ...any)) ([]HostResult, error) {
	var out []HostResult
	for i, e := range entries {
		r, err := h.Probe(ctx, e)
		if err != nil {
			return out, err
		}
		out = append(out, r)
		if (i+1)%50 == 0 {
			logf("%d of %d hosts", i+1, len(entries))
		}
	}
	return out, nil
}

// Main runs "admin v1b SUBCOMMAND". Exit codes: 0 pass, 1 fail or error, 2 usage.
func Main(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 26*time.Hour)
	defer cancel()
	var err error
	code := 0
	switch args[0] {
	case "sample":
		err = sample(ctx, args[1:])
	case "rerun":
		err = rerun(ctx, args[1:])
	case "compare":
		code, err = compare(ctx, args[1:])
	case "radar":
		err = radar(ctx, args[1:])
	default:
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "v1b:", err)
		return 1
	}
	return code
}

// Files: "-" is standard input or output, "s3:results-shadow/admin/..." the
// results bucket, an https URL a download (read only), anything else a local
// path. See internal/tools/files.
const usage = `admin v1b sample -tranco https://tranco-list.eu/top-1m.csv.zip -exclude s3:results-shadow/admin/<panel run>/panel.json -run ID [-seed N]
admin v1b rerun -run ID -regions us-east-1,us-west-2
admin v1b compare -run ID -regions us-east-1,us-west-2 [-bins FILE] [-out FILE]
admin v1b radar -run ID -regions R1,R2 [-token-secret ID | -token-file FILE] [-n 200] [-seed N] [-spread 24h] [-out FILE]`

type bucket struct {
	c    *awsapi.Client
	name string
}

func results() (bucket, error) {
	n := getenv("PQR_RESULTS_BUCKET")
	if n == "" {
		return bucket{}, errors.New("PQR_RESULTS_BUCKET is not set")
	}
	return bucket{awsapi.NewClient(getenv("AWS_REGION")), n}, nil
}

func (b bucket) get(ctx context.Context, key string, v any) error {
	body, err := b.c.GetObject(ctx, b.name, key)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, v)
}

func (b bucket) put(ctx context.Context, key string, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return b.c.PutObject(ctx, b.name, key, "application/json", body)
}

func sample(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sample", flag.ExitOnError)
	tranco := fs.String("tranco", "", "Tranco list, rank,domain")
	exclude := fs.String("exclude", "", "hosts to leave out: the regression panel (panel.json or one per line)")
	run := fs.String("run", "", "run ID")
	seed := fs.Uint64("seed", uint64(time.Now().UnixNano()), "sampling seed (record it)")
	_ = fs.Parse(args)
	list, err := readTranco(ctx, *tranco)
	if err != nil {
		return err
	}
	ex, err := readHosts(ctx, *exclude)
	if err != nil {
		return err
	}
	s := Sample(list, ex, *seed)
	b, err := results()
	if err != nil {
		return err
	}
	fmt.Printf("%d hosts sampled (seed %d); %s\n", len(s), *seed, InputKey(*run, PhaseFirst))
	return b.put(ctx, InputKey(*run, PhaseFirst), s)
}

// firstResults merges every region's first-phase results.
func load(ctx context.Context, b bucket, run, phase string, regions []string) ([]HostResult, error) {
	var out []HostResult
	for _, r := range regions {
		var rs []HostResult
		if err := b.get(ctx, ResultKey(run, phase, r), &rs); err != nil {
			if errors.Is(err, awsapi.ErrNotFound) {
				continue
			}
			return nil, err
		}
		out = append(out, rs...)
	}
	return out, nil
}

func rerun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("rerun", flag.ExitOnError)
	run := fs.String("run", "", "run ID")
	regions := fs.String("regions", "", "regions whose first-phase results to read")
	_ = fs.Parse(args)
	b, err := results()
	if err != nil {
		return err
	}
	first, err := load(ctx, b, *run, PhaseFirst, split(*regions))
	if err != nil {
		return err
	}
	var again []Entry
	for _, r := range first {
		if r.TLS13() && !r.Agrees() {
			again = append(again, r.Entry)
		}
	}
	fmt.Printf("%d disagreements to re-run from every region; %s\n", len(again), InputKey(*run, PhaseRerun))
	return b.put(ctx, InputKey(*run, PhaseRerun), again)
}

func compare(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("compare", flag.ExitOnError)
	run := fs.String("run", "", "run ID")
	regions := fs.String("regions", "", "probe regions")
	binsFile := fs.String("bins", "", "C's bins: JSON list of {host, bin, note}")
	out := fs.String("out", "-", "report (Markdown)")
	_ = fs.Parse(args)
	b, err := results()
	if err != nil {
		return 1, err
	}
	var s []Entry
	if err := b.get(ctx, InputKey(*run, PhaseFirst), &s); err != nil {
		return 1, err
	}
	first, err := load(ctx, b, *run, PhaseFirst, split(*regions))
	if err != nil {
		return 1, err
	}
	again, err := load(ctx, b, *run, PhaseRerun, split(*regions))
	if err != nil {
		return 1, err
	}
	var bins []Bin
	if *binsFile != "" {
		if err := files.Default.ReadJSON(ctx, *binsFile, &bins); err != nil {
			return 1, err
		}
	}
	o := Compare(s, first, again, bins)
	if err := report(ctx, *out, o.Report()); err != nil {
		return 1, err
	}
	fmt.Fprintf(os.Stderr, "%d of %d agree; persisting %d, unbinned %d, E2 %d\n", o.Agreed, o.Hosts, len(o.Persisting), len(o.Unbinned), len(o.E2))
	if !o.Passed {
		return 1, nil
	}
	return 0, nil
}

func radar(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("radar", flag.ExitOnError)
	run := fs.String("run", "", "run ID")
	regions := fs.String("regions", "", "probe regions")
	tokenSecret := fs.String("token-secret", getenv("PQR_RADAR_SECRET_ID"), "Secrets Manager secret holding a Cloudflare API token with Radar read access")
	tokenFile := fs.String("token-file", "", "or a file holding the token (local runs)")
	n := fs.Int("n", 200, "hosts to test")
	seed := fs.Uint64("seed", uint64(time.Now().UnixNano()), "choice seed (record it)")
	spread := fs.Duration("spread", 24*time.Hour, "spread the calls over this long: the endpoint's rate limits are not published")
	out := fs.String("out", "-", "report (Markdown)")
	_ = fs.Parse(args)
	var token string
	switch {
	case *tokenFile != "":
		t, err := os.ReadFile(*tokenFile)
		if err != nil {
			return err
		}
		token = string(t)
	case *tokenSecret != "":
		t, err := awsapi.NewClient(getenv("AWS_REGION")).GetSecretString(ctx, *tokenSecret)
		if err != nil {
			return err
		}
		token = t
	default:
		return errors.New("-token-secret or -token-file is required")
	}
	b, err := results()
	if err != nil {
		return err
	}
	first, err := load(ctx, b, *run, PhaseFirst, split(*regions))
	if err != nil {
		return err
	}
	picked := RadarPick(first, *n, *seed)
	rd := Radar{Token: strings.TrimSpace(token)}
	var got []RadarResult
	gap := *spread / time.Duration(max(1, len(picked)))
	for i, h := range picked {
		got = append(got, rd.Check(ctx, h.Host))
		if i < len(picked)-1 {
			time.Sleep(gap)
		}
	}
	if err := b.put(ctx, "results-shadow/v1b/"+*run+"/radar.json", got); err != nil {
		return err
	}
	return report(ctx, *out, RadarReport(CompareRadar(picked, got)))
}

// report writes a Markdown report and, when it goes to a file, also to
// standard output, so it is in the task's log.
func report(ctx context.Context, out, md string) error {
	if err := files.Default.Write(ctx, out, "text/markdown", []byte(md)); err != nil {
		return err
	}
	if out != "" && out != "-" {
		fmt.Print(md)
	}
	return nil
}

func split(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func readTranco(ctx context.Context, name string) ([]Ranked, error) {
	b, err := files.Default.Read(ctx, name)
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord = -1 // a ragged row is skipped, not fatal
	var out []Ranked
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if len(rec) < 2 {
			continue
		}
		if rank, err := strconv.Atoi(rec[0]); err == nil {
			out = append(out, Ranked{rec[1], rank})
		}
	}
}

func readHosts(ctx context.Context, name string) (map[string]bool, error) {
	out := map[string]bool{}
	if name == "" {
		return out, nil
	}
	b, err := files.Default.Read(ctx, name)
	if err != nil {
		return nil, err
	}
	var members []struct {
		Host string `json:"host"`
	}
	if json.Unmarshal(b, &members) == nil {
		for _, m := range members {
			out[strings.ToLower(m.Host)] = true
		}
		return out, nil
	}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out[strings.ToLower(l)] = true
		}
	}
	return out, nil
}

func getenv(k string) string { return strings.TrimSpace(os.Getenv(k)) }
