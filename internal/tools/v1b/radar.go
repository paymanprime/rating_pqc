package v1b

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

// RadarURL is Cloudflare Radar's host test (Stage 2 plan, "Radar cross-check").
const RadarURL = "https://api.cloudflare.com/client/v4/radar/post_quantum/tls/support"

// RadarResult is the API's answer for one host.
type RadarResult struct {
	Host    string `json:"host"`
	Kex     int    `json:"kex"`
	KexName string `json:"kexName"`
	PQ      bool   `json:"pq"`
	Bugs    struct {
		HRRFailure       bool `json:"hrrFailure"`
		SplitClientHello bool `json:"splitClientHello"`
		UnknownKeyshare  bool `json:"unknownKeyshare"`
	} `json:"bugs"`
	Error string `json:"error,omitempty"`
}

// Radar calls the host test with a token that has Radar read access.
type Radar struct {
	Token  string
	Client *http.Client
	URL    string // RadarURL unless a test sets it
}

// Check tests one host.
func (r Radar) Check(ctx context.Context, host string) RadarResult {
	u := r.URL
	if u == "" {
		u = RadarURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"?host="+url.QueryEscape(host), nil)
	if err != nil {
		return RadarResult{Host: host, Error: err.Error()}
	}
	req.Header.Set("Authorization", "Bearer "+r.Token)
	c := r.Client
	if c == nil {
		c = &http.Client{Timeout: time.Minute}
	}
	resp, err := c.Do(req)
	if err != nil {
		return RadarResult{Host: host, Error: err.Error()}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var env struct {
		Result  RadarResult `json:"result"`
		Success bool        `json:"success"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(b, &env); err != nil || !env.Success {
		msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
		if len(env.Errors) > 0 {
			msg += ": " + env.Errors[0].Message
		}
		return RadarResult{Host: host, Error: msg}
	}
	env.Result.Host = host
	return env.Result
}

// RadarPick chooses n hosts at random from those that agreed or disagreed,
// all TLS 1.3 hosts of the sample.
func RadarPick(results []HostResult, n int, seed uint64) []HostResult {
	var pool []HostResult
	for _, r := range results {
		if r.TLS13() {
			pool = append(pool, r)
		}
	}
	sort.Slice(pool, func(i, j int) bool { return pool[i].Host < pool[j].Host })
	rng := rand.New(rand.NewPCG(seed, ^seed))
	rng.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
	if len(pool) > n {
		pool = pool[:n]
	}
	return pool
}

// RadarRow compares one host's Radar answer with ours.
type RadarRow struct {
	Host                        string
	OurHybrid, RadarPQ          bool
	OurSplit, RadarSplit        bool
	OurRetryFailed, RadarHRRBug bool
	Error                       string
}

// Disagrees reports whether any compared flag differs.
func (r RadarRow) Disagrees() bool {
	return r.Error == "" && (r.OurHybrid != r.RadarPQ || r.OurSplit != r.RadarSplit || r.OurRetryFailed != r.RadarHRRBug)
}

// CompareRadar lines up Radar's flags with ours: its post-quantum flag with
// whether P1a got a hybrid, its split-ClientHello flag with our large-hello
// pattern, its retry-failure flag with P1a failing after a HelloRetryRequest.
// Radar's offer is not ours, so this is reported, not gated; an unexplained
// disagreement on the split flag is investigated before release.
func CompareRadar(ours []HostResult, radar []RadarResult) []RadarRow {
	by := map[string]RadarResult{}
	for _, r := range radar {
		by[r.Host] = r
	}
	var out []RadarRow
	for _, o := range ours {
		x, ok := by[o.Host]
		if !ok {
			continue
		}
		out = append(out, RadarRow{Host: o.Host,
			OurHybrid: strings.Contains(o.P1a.Group, "MLKEM"), RadarPQ: x.PQ,
			OurSplit: o.Drop == string(codecprobe.DropSplit), RadarSplit: x.Bugs.SplitClientHello,
			OurRetryFailed: o.P1a.HRR && o.P1a.Outcome != tlsprobe.OK, RadarHRRBug: x.Bugs.HRRFailure,
			Error: x.Error})
	}
	return out
}

// RadarReport renders the cross-check.
func RadarReport(rows []RadarRow) string {
	var b strings.Builder
	agree, errs := 0, 0
	var split []RadarRow
	for _, r := range rows {
		switch {
		case r.Error != "":
			errs++
		case !r.Disagrees():
			agree++
		}
		if r.Error == "" && r.OurSplit != r.RadarSplit {
			split = append(split, r)
		}
	}
	lo, hi := Wilson(agree, len(rows)-errs)
	fmt.Fprintf(&b, "## Radar cross-check (reported, not gated)\n\n%d of %d hosts agree on all three flags (%.2f%% to %.2f%%, Wilson); %d calls failed.\n\n", agree, len(rows)-errs, 100*lo, 100*hi, errs)
	if len(split) > 0 {
		b.WriteString("Split-ClientHello disagreements, to investigate before release:\n\n")
	}
	b.WriteString("| Host | Hybrid (ours / Radar) | Split (ours / Radar) | Retry failure (ours / Radar) |\n|---|---|---|---|\n")
	for _, r := range rows {
		if r.Disagrees() {
			fmt.Fprintf(&b, "| %s | %v / %v | %v / %v | %v / %v |\n", r.Host, r.OurHybrid, r.RadarPQ, r.OurSplit, r.RadarSplit, r.OurRetryFailed, r.RadarHRRBug)
		}
	}
	return b.String()
}
