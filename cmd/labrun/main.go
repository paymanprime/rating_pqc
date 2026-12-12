// Command labrun runs the Stage 2 lab (Stage 2 plan, "The lab"): it probes
// each configuration with the production probe code and compares the results
// with lab/stage2/expected/NN.json, field by field. It exits 1 if any
// configuration that gates the release differs from its file.
//
//	labrun -dir lab/stage2/expected -anchors /shared/anchors.pem -out observed.json
//	labrun -only 1,3,18 -resolve lab01=127.0.0.1:4431,lab03=127.0.0.1:4433   (local characterisation)
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/internal/tools/labrun"
	"github.com/paymanprime/rating_pqc/lab"
	"github.com/paymanprime/rating_pqc/probe/aia"
)

func main() {
	dir := flag.String("dir", "lab/stage2/expected", "directory of expected-result files")
	anchorsPath := flag.String("anchors", "", "PEM file of lab roots (the lab server writes it)")
	only := flag.String("only", "", "comma-separated configuration numbers")
	all := flag.Bool("all", false, "kept for old command lines: from R1 every configuration runs")
	parallel := flag.Int("parallel", 6, "configurations probed at once")
	out := flag.String("out", "", "write every observed field here as JSON")
	resolve := flag.String("resolve", "", "host=ip:port or host:port=ip:port overrides, comma-separated, for running outside Compose")
	timeout := flag.Duration("timeout", 10*time.Second, "answer and handshake timeout")
	wait := flag.Duration("wait", 0, "wait up to this long for the anchors file and every target to accept connections")
	flag.Parse()

	cs, err := labrun.Load(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "labrun:", err)
		os.Exit(2)
	}
	if *only != "" {
		want := map[int]bool{}
		for _, s := range strings.Split(*only, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil {
				fmt.Fprintln(os.Stderr, "labrun: -only:", err)
				os.Exit(2)
			}
			want[n] = true
		}
		var keep []labrun.Config
		for _, c := range cs {
			if want[c.ID] {
				keep = append(keep, c)
			}
		}
		cs = keep
	}
	env := &labrun.Env{Timeout: *timeout}
	overrides := map[string]netip.AddrPort{}
	for _, kv := range strings.Split(*resolve, ",") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			ap, err := netip.ParseAddrPort(v)
			if err != nil {
				fmt.Fprintln(os.Stderr, "labrun: -resolve:", err)
				os.Exit(2)
			}
			overrides[k] = ap
		}
	}
	if len(overrides) > 0 {
		for i := range cs {
			for j := range cs[i].Targets {
				tg := &cs[i].Targets[j]
				ap, ok := overrides[fmt.Sprintf("%s:%d", tg.Host, tg.Port)]
				if !ok {
					ap, ok = overrides[tg.Host]
				}
				if ok {
					cs[i].Targets[j].Host, cs[i].Targets[j].Port = ap.Addr().String(), int(ap.Port())
				}
			}
		}
	}
	if *wait > 0 {
		if err := waitReady(cs, *anchorsPath, *all, *wait); err != nil {
			fmt.Fprintln(os.Stderr, "labrun:", err)
			os.Exit(2)
		}
	}
	if *anchorsPath != "" {
		certs, err := readAnchors(*anchorsPath)
		for _, c := range certs {
			env.Anchors = append(env.Anchors, classify.Anchor{Cert: c, EnforceExpiry: true, EnforceConstraints: true})
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "labrun: anchors:", err)
			os.Exit(2)
		}
	}
	resolver := &net.Resolver{}
	env.Fetcher = &aia.Fetcher{
		Resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return resolver.LookupNetIP(ctx, "ip4", host)
		},
		CheckName: func(string) error { return nil },     // the lab's own issuer host
		CheckAddr: func(netip.Addr) error { return nil }, // on the Compose network
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	results := env.Run(ctx, cs, *all, *parallel)
	failed := 0
	for _, r := range results {
		c := r.Config
		state := "pass"
		switch {
		case r.Skipped != "":
			state = "skip"
		case !r.Passed():
			state = "FAIL"
			failed++ // from R1 every configuration gates
		}
		fmt.Printf("%02d  %-4s %-6s %s/%-8s %s\n", c.ID, state, c.Gates, c.Kind, c.Status, c.About)
		if r.Error != "" {
			fmt.Printf("      error: %s\n", r.Error)
		}
		for _, m := range r.Mismatches {
			t := m.Target
			if t != "" {
				t += " "
			}
			fmt.Printf("      %s%s: want %q, got %q\n", t, m.Field, m.Want, m.Got)
		}
		// What C reviews for sign-off: each field still to characterise, as
		// observed (the same values are in the -out file).
		for _, line := range labrun.AwaitingLines(r) {
			fmt.Printf("      observed %s\n", line)
		}
	}
	if *out != "" {
		b, _ := json.MarshalIndent(results, "", "  ")
		if err := os.WriteFile(*out, b, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "labrun:", err)
		}
	}
	if failed > 0 {
		fmt.Printf("%d configuration(s) that gate Stage 2 differ from their expected files\n", failed)
		os.Exit(1)
	}
}

func readAnchors(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return lab.ParseAnchors(b)
}

// waitReady waits for the lab: the anchors file written and every target
// accepting TCP connections. Compose starts the runner with the servers.
func waitReady(cs []labrun.Config, anchors string, all bool, d time.Duration) error {
	deadline := time.Now().Add(d)
	pending := map[string]bool{}
	_ = all // from R1 every configuration runs
	for _, c := range cs {
		for _, t := range c.Targets {
			pending[net.JoinHostPort(t.Host, strconv.Itoa(t.Port))] = true
		}
	}
	for time.Now().Before(deadline) {
		for a := range pending {
			if c, err := net.DialTimeout("tcp", a, time.Second); err == nil {
				c.Close()
				delete(pending, a)
			}
		}
		_, aerr := os.Stat(anchors)
		if len(pending) == 0 && (anchors == "" || aerr == nil) {
			return nil
		}
		time.Sleep(2 * time.Second)
	}
	var left []string
	for a := range pending {
		left = append(left, a)
	}
	return fmt.Errorf("lab not ready after %s: %v", d, left)
}
