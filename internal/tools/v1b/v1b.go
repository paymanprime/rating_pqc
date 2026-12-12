// Package v1b is the field-agreement test V1(b) (Stage 2 plan, "Field
// agreement, V1(b)"): on 1,000 public hosts, does P1a negotiate what OpenSSL
// 3.6's s_client negotiates with the same offer? Both run on the probe host,
// from the same address, within minutes of each other. A host agrees when the
// TLS version and the group match. Disagreements are re-run once from both
// regions; one that persists is binned by C (E1 to E4). Acceptance: at least
// 990 of 1,000 agree, every disagreement binned, none E2.
package v1b

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

// Strata of the sample.
const (
	StratumHigh = "1-10000"      // 400 hosts
	StratumLow  = "10001-100000" // 600 hosts
)

// Wanted is how many TLS 1.3 hosts each stratum contributes.
var Wanted = map[string]int{StratumHigh: 400, StratumLow: 600}

// Entry is one sampled host.
type Entry struct {
	Host    string `json:"host"`
	Rank    int    `json:"rank"`
	Stratum string `json:"stratum"`
}

// Ranked is a research-list host.
type Ranked struct {
	Host string
	Rank int
}

// Sample draws hosts at random from each stratum, in a random order,
// leaving out the regression panel and anything excluded. It over-samples
// by half, because hosts without TLS 1.3 on port 443 are removed after the
// harness has seen them; Compare takes the first Wanted TLS 1.3 hosts of each
// stratum in sample order.
func Sample(list []Ranked, exclude map[string]bool, seed uint64) []Entry {
	rng := rand.New(rand.NewPCG(seed, ^seed))
	by := map[string][]Entry{}
	for _, r := range list {
		if exclude[strings.ToLower(r.Host)] {
			continue
		}
		switch {
		case r.Rank >= 1 && r.Rank <= 10000:
			by[StratumHigh] = append(by[StratumHigh], Entry{r.Host, r.Rank, StratumHigh})
		case r.Rank > 10000 && r.Rank <= 100000:
			by[StratumLow] = append(by[StratumLow], Entry{r.Host, r.Rank, StratumLow})
		}
	}
	var out []Entry
	for _, s := range []string{StratumHigh, StratumLow} {
		es := by[s]
		rng.Shuffle(len(es), func(i, j int) { es[i], es[j] = es[j], es[i] })
		n := min(len(es), Wanted[s]*3/2)
		out = append(out, es[:n]...)
	}
	return out
}

// Ref is what s_client negotiated.
type Ref struct {
	Version string `json:"version,omitempty"` // "1.3", "1.2"
	Group   string `json:"group,omitempty"`   // named as the codec names groups
	HRR     bool   `json:"hrr,omitempty"`
	Error   string `json:"error,omitempty"`
}

// SClientArgs is the reference command (Stage 2 plan, V1(b)): P1a's offer,
// with key shares for the hybrid and X25519 as P1a sends. The address is
// resolved by the harness, so s_client does no DNS of its own and connects
// to the address P1a used.
func SClientArgs(addr netip.Addr, host string) []string {
	return []string{"s_client", "-connect", netip.AddrPortFrom(addr, 443).String(), "-servername", host, "-tls1_3",
		"-groups", "*X25519MLKEM768:*X25519:P-256:P-384", "-msg"}
}

var (
	reNegotiated = regexp.MustCompile(`(?m)^Negotiated TLS1\.3 group: (\S+)`)
	reTempKey    = regexp.MustCompile(`(?m)^(?:Peer|Server) Temp Key: (?:ECDH, )?([A-Za-z0-9_-]+)`)
	reProtocol   = regexp.MustCompile(`(?m)^\s*Protocol\s*: TLSv(1\.[23])|New, TLSv(1\.[23]), Cipher`)
	reHello      = regexp.MustCompile(`(?m)^>>> TLS 1\.[23],? Handshake \[length [0-9a-f]+\], ClientHello`)
)

// opensslNames maps OpenSSL's group names to the codec's.
var opensslNames = map[string]string{"X25519": "X25519", "prime256v1": "P-256", "secp256r1": "P-256", "P-256": "P-256",
	"secp384r1": "P-384", "P-384": "P-384", "X25519MLKEM768": "X25519MLKEM768", "SecP256r1MLKEM768": "SecP256r1MLKEM768",
	"SecP384r1MLKEM1024": "SecP384r1MLKEM1024", "secp521r1": "P-521"}

// ParseSClient reads s_client's output: the negotiated group (named on its
// own line for hybrids, as the peer's temporary key otherwise), the protocol,
// and whether a second ClientHello was sent (a HelloRetryRequest came back).
func ParseSClient(out string) Ref {
	var r Ref
	if m := reNegotiated.FindStringSubmatch(out); m != nil && m[1] != "<NULL>" { // <NULL>: no handshake
		r.Group = name(m[1])
	} else if m := reTempKey.FindStringSubmatch(out); m != nil {
		r.Group = name(m[1])
	}
	if m := reProtocol.FindStringSubmatch(out); m != nil {
		r.Version = m[1] + m[2]
	}
	r.HRR = len(reHello.FindAllString(out, -1)) >= 2
	if r.Group == "" || r.Version == "" {
		r.Error = "no handshake: " + firstErrorLine(out)
		r.Group, r.Version = "", ""
	}
	return r
}

func name(s string) string {
	if n, ok := opensslNames[s]; ok {
		return n
	}
	return s
}

func firstErrorLine(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "alert") || strings.Contains(l, "error") || strings.Contains(l, "errno") {
			if len(l) > 160 {
				l = l[:160]
			}
			return strings.TrimSpace(l)
		}
	}
	return "unknown"
}

// P1aObs is P1a's answer, in the same terms.
type P1aObs struct {
	Outcome string `json:"outcome"`
	Version string `json:"version,omitempty"`
	Group   string `json:"group,omitempty"`
	HRR     bool   `json:"hrr,omitempty"` // a HelloRetryRequest came back, as seen in the transcript
}

// HostResult is one host's run in one region.
type HostResult struct {
	Entry
	Region  string    `json:"region"`
	Addr    string    `json:"addr,omitempty"`
	At      time.Time `json:"at"`
	Skipped string    `json:"skipped,omitempty"` // not probed: no address, opted out, deny list stale
	P1a     P1aObs    `json:"p1a"`
	Ref     Ref       `json:"ref"`
	// For the Radar cross-check: the drop pattern of this run and the P4 class.
	Drop string `json:"drop,omitempty"`
	P4   string `json:"p4,omitempty"`
}

// TLS13 reports whether the host answered P1a with TLS 1.3: the sample's
// condition.
func (h HostResult) TLS13() bool { return h.P1a.Outcome == tlsprobe.OK && h.P1a.Version == "1.3" }

// Agrees reports whether P1a and s_client negotiated the same version and group.
func (h HostResult) Agrees() bool {
	return h.P1a.Outcome == tlsprobe.OK && h.Ref.Error == "" && h.P1a.Version == h.Ref.Version && h.P1a.Group == h.Ref.Group
}

// Guard is the probe host's deny-list guard.
type Guard interface {
	MayProbe(now time.Time) bool
	CheckName(name string, now time.Time) error
	CheckAddr(a netip.Addr, now time.Time) error
}

// Harness runs P1a and the reference client on the probe host. Every
// connection, s_client's included, passes the guard and the limiter.
type Harness struct {
	TLS     *tlsprobe.Prober
	Codec   *codecprobe.Runner
	OpenSSL string
	Guard   Guard
	Acquire func(ctx context.Context, a netip.Addr, host string) (func(), error)
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	Region  string
	Timeout time.Duration

	sclientPort uint16 // tests point s_client at a local server; 0 is 443
}

// ErrStale stops the run: the deny list is too old to probe with.
var ErrStale = errors.New("v1b: deny list stale")

// Probe runs one host.
func (h *Harness) Probe(ctx context.Context, e Entry) (HostResult, error) {
	r := HostResult{Entry: e, Region: h.Region, At: time.Now().UTC()}
	if !h.Guard.MayProbe(time.Now()) {
		return r, ErrStale
	}
	if err := h.Guard.CheckName(e.Host, time.Now()); err != nil {
		r.Skipped = "name refused: " + err.Error()
		return r, nil
	}
	addrs, err := h.Resolve(ctx, e.Host)
	if err != nil || len(addrs) == 0 {
		r.Skipped = fmt.Sprintf("no IPv4 address: %v", err)
		return r, nil
	}
	a := addrs[0]
	r.Addr = a.String()
	if err := h.Guard.CheckAddr(a, time.Now()); err != nil {
		r.Skipped = "address refused: " + err.Error()
		return r, nil
	}
	tg := tlsprobe.Target{Addr: a, Port: 443, SNI: e.Host}
	once := func(f func()) error {
		release, err := h.Acquire(ctx, a, e.Host)
		if err != nil {
			return err
		}
		defer release()
		f()
		return nil
	}
	var p1a, p1c tlsprobe.Result
	if err := once(func() { p1a = h.TLS.Run(ctx, tlsconfig.P1a, tg) }); err != nil {
		return r, err
	}
	r.P1a = P1aObs{Outcome: p1a.Outcome, HRR: p1a.Flight.HRR}
	if p1a.Outcome == tlsprobe.OK {
		r.P1a.Version = versionName(p1a.Version)
		r.P1a.Group = hello.Group(p1a.CurveID).String()
	}
	if err := once(func() { r.Ref = h.sclient(ctx, a, e.Host) }); err != nil {
		return r, err
	}
	if !r.TLS13() {
		return r, nil // not in the sample: no more connections
	}
	if err := once(func() { p1c = h.TLS.Run(ctx, tlsconfig.P1c, tg) }); err != nil {
		return r, err
	}
	by := map[string]*codecprobe.Observation{}
	for _, n := range codecprobe.Hellos([]string{codecprobe.JobP4, codecprobe.JobDrop}) {
		var o codecprobe.Observation
		if err := once(func() { o = h.Codec.Run(ctx, n, tg) }); err != nil {
			return r, err
		}
		by[n] = &o
	}
	c := codecprobe.P1{Outcome: p1c.Outcome, Group: p1c.CurveID}
	r.P4 = string(codecprobe.ClassifyP4(by, c))
	r.Drop = string(codecprobe.Drop(codecprobe.StatusOfP1(c), codecprobe.StatusOf(by[codecprobe.LC]), codecprobe.StatusOf(by[codecprobe.H1])))
	return r, nil
}

func (h *Harness) sclient(ctx context.Context, a netip.Addr, host string) Ref {
	t := h.Timeout
	if t == 0 {
		t = 15 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	args := SClientArgs(a, host)
	if h.sclientPort != 0 {
		args[2] = netip.AddrPortFrom(a, h.sclientPort).String()
	}
	cmd := exec.CommandContext(cctx, h.OpenSSL, args...)
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.CombinedOutput()
	r := ParseSClient(string(out))
	if r.Error != "" && err != nil {
		r.Error += " (" + err.Error() + ")"
	}
	return r
}

func versionName(v uint16) string {
	switch v {
	case hello.VersionTLS13:
		return "1.3"
	case hello.VersionTLS12:
		return "1.2"
	}
	return fmt.Sprintf("0x%04X", v)
}

// Bins for a persisting disagreement.
const (
	E1 = "E1" // the server answers inconsistently: both clients see both answers on repeat
	E2 = "E2" // our bug: blocks release until fixed and the host re-run
	E3 = "E3" // a reference-tool bug
	E4 = "E4" // the offers differ in a way the harness missed: fix the harness and re-run
)

// Bin is C's diagnosis of one disagreement, from packet captures.
type Bin struct {
	Host string `json:"host"`
	Bin  string `json:"bin"`
	Note string `json:"note"`
}

// Outcome of V1(b).
type Outcome struct {
	Hosts       int
	Agreed      int
	Transient   []string // disagreed once, agreed on both re-runs
	Persisting  []string
	Unbinned    []string
	Bins        map[string]Bin
	E2          []string
	Lo, Hi      float64 // 95% Wilson interval for the agreement rate
	Passed      bool
	ShortStrata map[string]int // strata with fewer TLS 1.3 hosts than wanted
}

// Compare takes the first run's results (all regions' files merged; one
// result per host) and the re-runs, picks the first Wanted TLS 1.3 hosts per
// stratum in sample order, and applies the acceptance rule.
func Compare(sample []Entry, first []HostResult, reruns []HostResult, bins []Bin) Outcome {
	o := Outcome{Bins: map[string]Bin{}, ShortStrata: map[string]int{}}
	for _, b := range bins {
		o.Bins[b.Host] = b
	}
	firstBy := map[string]HostResult{}
	for _, r := range first {
		firstBy[r.Host] = r
	}
	rerunBy := map[string][]HostResult{}
	for _, r := range reruns {
		rerunBy[r.Host] = append(rerunBy[r.Host], r)
	}
	taken := map[string]int{}
	for _, e := range sample {
		r, ok := firstBy[e.Host]
		if !ok || !r.TLS13() || taken[e.Stratum] >= Wanted[e.Stratum] {
			continue
		}
		taken[e.Stratum]++
		o.Hosts++
		if r.Agrees() {
			o.Agreed++
			continue
		}
		rr := rerunBy[e.Host]
		regions := map[string]bool{}
		allAgree := len(rr) > 0
		for _, x := range rr {
			regions[x.Region] = true
			allAgree = allAgree && x.Agrees()
		}
		if allAgree && len(regions) >= 2 {
			o.Agreed++
			o.Transient = append(o.Transient, e.Host)
			continue
		}
		o.Persisting = append(o.Persisting, e.Host)
		b, ok := o.Bins[e.Host]
		switch {
		case !ok || b.Bin == "":
			o.Unbinned = append(o.Unbinned, e.Host)
		case b.Bin == E2:
			o.E2 = append(o.E2, e.Host)
		}
	}
	for s, n := range Wanted {
		if taken[s] < n {
			o.ShortStrata[s] = taken[s]
		}
	}
	o.Lo, o.Hi = Wilson(o.Agreed, o.Hosts)
	o.Passed = o.Hosts >= 1000 && o.Agreed >= 990 && len(o.Unbinned) == 0 && len(o.E2) == 0
	sort.Strings(o.Persisting)
	return o
}

// Wilson is the 95% Wilson score interval for x successes in n.
func Wilson(x, n int) (lo, hi float64) {
	if n == 0 {
		return 0, 0
	}
	const z = 1.959964
	p, nf := float64(x)/float64(n), float64(n)
	d := 1 + z*z/nf
	c := (p + z*z/(2*nf)) / d
	h := z * math.Sqrt(p*(1-p)/nf+z*z/(4*nf*nf)) / d
	return c - h, math.Min(1, c+h)
}

// Report renders the outcome for the release record.
func (o Outcome) Report() string {
	var b strings.Builder
	verdict := "passes"
	if !o.Passed {
		verdict = "**does not pass**"
	}
	fmt.Fprintf(&b, "## V1(b): P1a against OpenSSL 3.6 s_client\n\n%d of %d hosts agree (%.2f%% to %.2f%% with 95%% confidence, Wilson). V1(b) %s.\n\n",
		o.Agreed, o.Hosts, 100*o.Lo, 100*o.Hi, verdict)
	fmt.Fprintf(&b, "- Disagreed once, agreed on both re-runs: %d\n- Persisting disagreements: %d, of which unbinned %d and E2 %d\n",
		len(o.Transient), len(o.Persisting), len(o.Unbinned), len(o.E2))
	for s, n := range o.ShortStrata {
		fmt.Fprintf(&b, "- Stratum %s has only %d TLS 1.3 hosts of %d wanted: sample more\n", s, n, Wanted[s])
	}
	if len(o.Persisting) > 0 {
		b.WriteString("\n| Host | Bin | Note |\n|---|---|---|\n")
		for _, h := range o.Persisting {
			x := o.Bins[h]
			fmt.Fprintf(&b, "| %s | %s | %s |\n", h, x.Bin, x.Note)
		}
	}
	return b.String()
}
