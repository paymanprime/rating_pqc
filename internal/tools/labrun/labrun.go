// Package labrun runs the Stage 2 lab: it probes each lab configuration with
// the production probe code and compares the results with the configuration's
// expected-result file, field by field (Stage 2 plan, "The lab").
//
// An expected file names the fields it checks; the runner reports every field
// it observed, so a characterised configuration's first run can be reviewed,
// checked with an independent client and frozen.
package labrun

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/probe/aia"
	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
	"github.com/paymanprime/rating_pqc/verify/config"
)

// Kinds of expected result.
const (
	Specified     = "S" // fixed in advance by documentation
	Characterised = "C" // observed, checked with an independent client, signed off, frozen
)

// Gates says which release a configuration gates.
const (
	GatesStage2 = "stage2" // configurations 1 to 31
	GatesR1     = "r1"     // 32 to 40: their probes arrive in R1
)

// Statuses of an expected file.
const (
	StatusFrozen   = "frozen"   // specified, or characterised and signed off
	StatusAwaiting = "awaiting" // characterised: first run recorded, C's sign-off pending
)

// Config is one expected-result file.
type Config struct {
	ID        int      `json:"id"`
	About     string   `json:"about"`
	Kind      string   `json:"kind"`
	Gates     string   `json:"gates"`
	Status    string   `json:"status"`
	SignedOff string   `json:"signed_off,omitempty"` // C's initials and date, for characterised results
	Basis     string   `json:"basis,omitempty"`      // the source of a specified result, or the characterisation record
	Probes    []string `json:"probes"`               // P1, P4, P6-drop, P6-draft, P6-t12, P2, chain; R1: ssh, smtp, dnssec, oidc
	// Characterise names fields whose value awaits the first run (Kind C, or
	// a specified configuration whose software leaves a field open). They do
	// not gate until C records them in Expect.
	Characterise []string `json:"characterise,omitempty"`
	Targets      []Target `json:"targets"`
}

// Target is one server of a configuration and what it must show.
type Target struct {
	Name   string            `json:"name"` // "" for a single target
	Host   string            `json:"host"` // address to connect to: a Compose service name, or host:port
	Port   int               `json:"port"`
	SNI    string            `json:"sni"`
	Expect map[string]string `json:"expect"`
	// Export is the server's configuration as a supplier would export it
	// (Stage 4, W-05): the configuration verifier predicts what the probes
	// must see, and "config.e3" reports whether the observation agrees.
	Export string `json:"export,omitempty"`
}

// Load reads every NN.json under dir, in order.
func Load(dir string) ([]Config, error) {
	files, err := filepath.Glob(filepath.Join(dir, "[0-9][0-9].json"))
	if err != nil {
		return nil, err
	}
	var out []Config
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var c Config
		dec := json.NewDecoder(strings.NewReader(string(b)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if want := fmt.Sprintf("%02d.json", c.ID); filepath.Base(f) != want {
			return nil, fmt.Errorf("%s: id %d belongs in %s", f, c.ID, want)
		}
		if err := c.validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (c Config) validate() error {
	if c.Kind != Specified && c.Kind != Characterised {
		return fmt.Errorf("kind %q", c.Kind)
	}
	if c.Gates != GatesStage2 && c.Gates != GatesR1 {
		return fmt.Errorf("gates %q", c.Gates)
	}
	if c.Status != StatusFrozen && c.Status != StatusAwaiting {
		return fmt.Errorf("status %q", c.Status)
	}
	if c.Kind == Specified && c.Status != StatusFrozen {
		return errors.New("a specified result is frozen from the start")
	}
	if c.Kind == Characterised && c.Status == StatusFrozen && c.SignedOff == "" {
		return errors.New("a frozen characterised result needs C's sign-off")
	}
	if len(c.Targets) == 0 {
		return errors.New("no targets")
	}
	for _, t := range c.Targets {
		if len(t.Expect) == 0 {
			return fmt.Errorf("target %q expects nothing", t.Name)
		}
	}
	return nil
}

// Env is what probing needs.
type Env struct {
	Anchors []classify.Anchor
	Fetcher *aia.Fetcher
	// Resolve maps a target host to an address; nil uses DNS.
	Resolve func(ctx context.Context, host string) (netip.Addr, error)
	Timeout time.Duration
}

func (e *Env) resolve(ctx context.Context, host string) (netip.Addr, error) {
	if e.Resolve != nil {
		return e.Resolve(ctx, host)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a, nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("resolve %s: %v", host, err)
	}
	return ips[0], nil
}

func groupName(g uint16) string { return hello.Group(g).String() }

func version(v uint16) string {
	switch v {
	case hello.VersionTLS13:
		return "1.3"
	case hello.VersionTLS12:
		return "1.2"
	case 0:
		return ""
	}
	return fmt.Sprintf("0x%04X", v)
}

func has(probes []string, p string) bool {
	for _, x := range probes {
		if x == p {
			return true
		}
	}
	return false
}

// Observe runs the configuration's probes against one target and returns
// every field observed. The drop test runs twice and the two runs are
// combined as two regions would be.
func (e *Env) Observe(ctx context.Context, c Config, t Target) (map[string]string, error) {
	addr, err := e.resolve(ctx, t.Host)
	if err != nil {
		return nil, err
	}
	timeout := e.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	if r1 := r1Probes(c.Probes); len(r1) > 0 {
		return e.observeR1(ctx, r1, t, addr, timeout)
	}
	dial := tlsprobe.GuardedDial(func(netip.Addr) error { return nil }, 5*time.Second)
	p1 := &tlsprobe.Prober{Dial: dial, HandshakeTimeout: timeout}
	cr := &codecprobe.Runner{Dial: dial, AnswerTimeout: timeout}
	tg := tlsprobe.Target{Addr: addr, Port: uint16(t.Port), SNI: t.SNI}
	out := map[string]string{}
	in := classify.EndpointInput{Host: t.SNI, Now: time.Now(), Anchors: e.Anchors}

	runs := 1
	if has(c.Probes, codecprobe.JobDrop) {
		runs = 2
	}
	for run := 1; run <= runs; run++ {
		region := "run" + strconv.Itoa(run)
		if has(c.Probes, "P1") || has(c.Probes, "chain") || run > 1 {
			for _, probe := range tlsconfig.Probes { // the second run stands in for the other region's retry
				r := p1.Run(ctx, probe, tg)
				o := classify.Observation{Probe: probe.Name, Region: region, Addr: addr, Outcome: r.Outcome, Version: r.Version, CurveID: r.CurveID, HRR: r.HRR}
				for _, der := range r.Chain {
					if cert, err := x509.ParseCertificate(der); err == nil {
						o.Chain = append(o.Chain, cert)
					}
				}
				in.Obs = append(in.Obs, o)
				if run == 1 {
					k := strings.ToLower(probe.Name)
					out[k+".outcome"] = r.Outcome
					if r.Outcome == tlsprobe.OK {
						out[k+".version"] = version(r.Version)
						out[k+".group"] = groupName(r.CurveID)
						out[k+".hrr"] = strconv.FormatBool(r.HRR)
					}
				}
			}
		}
		jobs := []string{}
		for _, p := range c.Probes {
			if p == codecprobe.JobP2 || (run > 1 && p != codecprobe.JobDrop) {
				continue
			}
			jobs = append(jobs, p)
		}
		for _, n := range codecprobe.Hellos(jobs) {
			o := cr.Run(ctx, n, tg)
			in.Codec = append(in.Codec, classify.CodecObs{Region: region, Attempt: run, Obs: o})
			if run == 1 {
				out["hello."+n] = summary(o)
			}
		}
	}
	res := classify.ClassifyEndpoint(in, classify.ChromeP256)
	if len(res.FetchURLs) > 0 && e.Fetcher != nil {
		for _, u := range res.FetchURLs {
			ders, err := e.Fetcher.Fetch(ctx, u)
			if err != nil {
				continue
			}
			for _, der := range ders {
				if cert, err := x509.ParseCertificate(der); err == nil {
					in.Fetched = append(in.Fetched, cert)
				}
			}
		}
		res = classify.ClassifyEndpoint(in, classify.ChromeP256)
	}
	if has(c.Probes, codecprobe.JobP4) {
		out["p4"] = string(res.Stage2.Policy)
	}
	if has(c.Probes, codecprobe.JobDrop) {
		out["drop"] = string(res.Stage2.Drop)
	}
	if has(c.Probes, codecprobe.JobDraft) {
		out["draft"] = strconv.FormatBool(res.Stage2.Draft)
	}
	if has(c.Probes, codecprobe.JobT12) {
		var o *codecprobe.Observation
		for i := range in.Codec {
			if in.Codec[i].Obs.Probe == codecprobe.T12 {
				o = &in.Codec[i].Obs
			}
		}
		r := codecprobe.ReadT12(o)
		out["t12.served"], out["t12.also_tls13"] = strconv.FormatBool(r.Served), strconv.FormatBool(r.AlsoTLS13)
	}
	p2 := map[string]string{}
	if has(c.Probes, codecprobe.JobP2) {
		_, sup := cr.RunP2(ctx, tg, nil)
		var yes, unknown []string
		for _, s := range sup {
			p2[groupName(s.Group)] = string(s.Support)
			switch s.Support {
			case codecprobe.Supported:
				yes = append(yes, groupName(s.Group))
			case codecprobe.NotSupported:
			default:
				unknown = append(unknown, groupName(s.Group)+":"+string(s.Support))
			}
		}
		out["p2.supported"], out["p2.unknown"] = strings.Join(yes, ","), strings.Join(unknown, ",")
	}
	if t.Export != "" {
		p4 := map[string]string{}
		for _, co := range in.Codec {
			switch co.Obs.Probe {
			case codecprobe.H1, codecprobe.H2, codecprobe.H3, codecprobe.H4:
				if co.Attempt == 1 {
					p4[strings.TrimPrefix(co.Obs.Probe, "P4-")] = codecprobe.AnswerOf(&co.Obs).String()
				}
			}
		}
		verifyExport(out, t.Export, func(e *config.Export) config.Result {
			return config.VerifyTLS(e, config.TLSObserved{P4: p4, P2: p2})
		})
	}
	if has(c.Probes, "chain") || has(c.Probes, "P1") {
		out["status"] = res.Status
		if res.Status != classify.StatusNotMeasured {
			out["chain.class"] = res.Class.String()
		}
		var codes []string
		for _, f := range res.Findings {
			codes = append(codes, f.Code)
		}
		sort.Strings(codes)
		out["findings"] = strings.Join(codes, ",")
	}
	return out, nil
}

// verifyExport runs the configuration verifier on a target's export and
// records its decision.
func verifyExport(out map[string]string, text string, verify func(*config.Export) config.Result) {
	e, err := config.ParseExport(text)
	if err != nil {
		out["config.error"] = err.Error()
		return
	}
	r := verify(e)
	out["config.e3"] = strconv.FormatBool(r.E3)
	out["config.predicted"] = r.Predicted
	out["config.contradictions"] = strconv.Itoa(r.Contradictions())
	var fs []string
	for _, f := range r.Findings {
		fs = append(fs, f.Kind+": "+f.Detail)
	}
	out["config.findings"] = strings.Join(fs, "; ")
}

// summary is one hello's answer in a few words, for the observed report.
func summary(o codecprobe.Observation) string {
	switch {
	case o.Outcome == codecprobe.Answer && o.Kind == codecprobe.KindAlert:
		return fmt.Sprintf("alert %d", o.Alert)
	case o.Outcome == codecprobe.Answer:
		return fmt.Sprintf("%s %s %s", o.Kind, version(o.Version), groupName(o.Group))
	case o.Outcome == codecprobe.Lost:
		return "lost " + o.Lost
	}
	return o.Outcome
}

// Mismatch is one expected field the observation did not match.
type Mismatch struct {
	Target, Field, Want, Got string
}

// Compare checks the expected fields of t against what was observed.
// "findings.has" lists codes that must all be present, "findings.not" codes
// that must all be absent; every other field must match exactly.
func Compare(t Target, got map[string]string) []Mismatch {
	var out []Mismatch
	keys := make([]string, 0, len(t.Expect))
	for k := range t.Expect {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	present := map[string]bool{}
	for _, f := range strings.Split(got["findings"], ",") {
		present[f] = f != ""
	}
	for _, k := range keys {
		want := t.Expect[k]
		switch k {
		case "findings.has", "findings.not":
			for _, code := range strings.Split(want, ",") {
				if (k == "findings.has") != present[code] {
					out = append(out, Mismatch{t.Name, k, code, got["findings"]})
				}
			}
			continue
		}
		g, ok := got[k]
		if !ok {
			g = "(not observed)"
		}
		if g != want {
			out = append(out, Mismatch{t.Name, k, want, g})
		}
	}
	return out
}

// Result is one configuration's run.
type Result struct {
	Config     Config                       `json:"config"`
	Observed   map[string]map[string]string `json:"observed"` // by target name
	Mismatches []Mismatch                   `json:"mismatches"`
	Error      string                       `json:"error,omitempty"`
	Skipped    string                       `json:"skipped,omitempty"`
}

// AwaitingLines lists, for C's review, the observed value of every field the
// configuration still has to characterise, by target ("target field=value"),
// and for an awaiting characterised configuration also P1a's group, the P4
// class and P2's groups.
func AwaitingLines(r Result) []string {
	fields := append([]string(nil), r.Config.Characterise...)
	if r.Config.Kind == Characterised && r.Config.Status == StatusAwaiting {
		for _, f := range []string{"p1a.group", "p4", "p2.supported"} {
			if !slices.Contains(fields, f) {
				fields = append(fields, f)
			}
		}
	}
	var out []string
	for _, t := range r.Config.Targets {
		obs := r.Observed[t.Name]
		name := t.Name
		if name == "" {
			name = "-"
		}
		for _, f := range fields {
			if v, ok := obs[f]; ok {
				out = append(out, fmt.Sprintf("%s %s=%s", name, f, v))
			}
		}
	}
	return out
}

// Passed reports whether the configuration produced its expected results.
func (r Result) Passed() bool { return r.Skipped == "" && r.Error == "" && len(r.Mismatches) == 0 }

// Run probes the configurations, up to parallel at a time. From R1 (Stage 3)
// configurations 32 to 40 run with the rest: their probes now exist.
func (e *Env) Run(ctx context.Context, cs []Config, all bool, parallel int) []Result {
	out := make([]Result, len(cs))
	if parallel < 1 {
		parallel = 1
	}
	_ = all // from R1 every configuration runs and gates; the flag is kept for old command lines
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, c := range cs {
		out[i] = Result{Config: c, Observed: map[string]map[string]string{}}
		wg.Add(1)
		go func(i int, c Config) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var errs []string
			for _, t := range c.Targets {
				got, err := e.Observe(ctx, c, t)
				if err != nil {
					errs = append(errs, fmt.Sprintf("%s: %v", t.Name, err))
					continue
				}
				out[i].Observed[t.Name] = got
				out[i].Mismatches = append(out[i].Mismatches, Compare(t, got)...)
			}
			out[i].Error = strings.Join(errs, "; ")
		}(i, c)
	}
	wg.Wait()
	return out
}
