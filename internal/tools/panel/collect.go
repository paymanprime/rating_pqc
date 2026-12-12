package panel

import (
	"context"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

// FromResult computes the six fields for each name in one shadow result,
// with the production classifier. Fields a probe set did not produce (P4,
// drop and draft under R0) are left out.
func FromResult(r probemsg.Result, anchors []classify.Anchor, now time.Time) Run {
	certs := map[string]*x509.Certificate{}
	for k, der := range r.Certs {
		if c, err := x509.ParseCertificate(der); err == nil {
			certs[k] = c
		}
	}
	ins := map[string]*classify.EndpointInput{}
	in := func(host string) *classify.EndpointInput {
		if ins[host] == nil {
			ins[host] = &classify.EndpointInput{Host: host, Now: now, Anchors: anchors}
		}
		return ins[host]
	}
	p1a := map[string]tlsprobe.Result{}
	for _, o := range r.Observations {
		addr, _ := netip.ParseAddr(o.Addr)
		ob := classify.Observation{Probe: o.Probe, Region: r.Region, Addr: addr, Outcome: o.Outcome, Version: o.Version, CurveID: o.CurveID, HRR: o.HRR}
		for _, h := range o.Chain {
			if c := certs[h]; c != nil {
				ob.Chain = append(ob.Chain, c)
			} else {
				ob.Chain = nil
				break
			}
		}
		e := in(o.SNI)
		e.Obs = append(e.Obs, ob)
		if o.Probe == "P1a" {
			p1a[o.SNI] = o.Result
		}
	}
	for _, c := range r.Codec {
		e := in(c.SNI)
		e.Codec = append(e.Codec, classify.CodecObs{Region: r.Region, Attempt: r.Attempt, Obs: c.Observation})
	}
	out := Run{}
	for host, e := range ins {
		res := classify.ClassifyEndpoint(*e, classify.ChromeP256)
		f := map[string]string{}
		if p, ok := p1a[host]; ok {
			if p.Outcome == tlsprobe.OK {
				f[FieldVersion] = versionName(p.Version)
				f[FieldGroup] = hello.Group(p.CurveID).String()
			} else {
				f[FieldVersion], f[FieldGroup] = "failed: "+p.Outcome, ""
			}
		}
		if res.Status == classify.StatusNotMeasured {
			f[FieldChain] = "not measured"
		} else {
			f[FieldChain] = res.Class.String()
		}
		if len(e.Codec) > 0 {
			f[FieldP4] = string(res.Stage2.Policy)
			f[FieldDraft] = strconv.FormatBool(res.Stage2.Draft)
			f[FieldDrop] = string(codecprobe.DropNotMeasured)
			if len(res.Stage2.DropRegions) > 0 {
				f[FieldDrop] = string(res.Stage2.DropRegions[0]) // one run, one region: the pattern itself
			}
		}
		out[host] = f
	}
	return out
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

// Merge adds b's hosts to a.
func (r Run) Merge(b Run) {
	for h, f := range b {
		r[h] = f
	}
}

// Member is one panel endpoint.
type Member struct {
	Host    string `json:"host"`
	Rank    int    `json:"rank"`
	Stratum string `json:"stratum"` // top, or the class it had in the first run
}

// Strata of the 200 lower-ranked endpoints (Stage 2 plan, "The regression panel").
const (
	StratumTop       = "top"
	StratumHybrid    = "hybrid"
	StratumClassical = "classical"
	StratumRetrying  = "retrying"
	StratumFailing   = "failing"
)

// StratumOf assigns an endpoint to a stratum from its first-run fields.
func StratumOf(f map[string]string) string {
	switch {
	case strings.HasPrefix(f[FieldVersion], "failed") || f[FieldDrop] == string(codecprobe.DropSplit) || f[FieldDrop] == string(codecprobe.DropPQLost):
		return StratumFailing
	case f[FieldP4] == "retries-for-hybrid":
		return StratumRetrying
	case hello.Group(0).String() != f[FieldGroup] && isHybridName(f[FieldGroup]):
		return StratumHybrid
	}
	return StratumClassical
}

func isHybridName(g string) bool { return strings.Contains(g, "MLKEM") }

// Ranked is a candidate host and its research-list rank.
type Ranked struct {
	Host string
	Rank int
}

// Build chooses the panel: the 300 highest-ranked hosts that negotiated TLS
// 1.3 in the screening run, and 200 from ranks 10,000 to 100,000 split evenly
// over the four strata (topped up from the others where a stratum is short).
// exclude holds hosts that must never be on it: customers' domains and
// anything a user entered.
func Build(candidates []Ranked, screen Run, exclude map[string]bool, seed uint64) []Member {
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Rank < candidates[j].Rank })
	var out []Member
	byStratum := map[string][]Member{}
	for _, c := range candidates {
		f, ok := screen[c.Host]
		if !ok || exclude[c.Host] {
			continue
		}
		switch {
		case c.Rank < 10000 && len(out) < 300 && f[FieldVersion] == "1.3":
			out = append(out, Member{c.Host, c.Rank, StratumTop})
		case c.Rank >= 10000 && c.Rank <= 100000:
			s := StratumOf(f)
			byStratum[s] = append(byStratum[s], Member{c.Host, c.Rank, s})
		}
	}
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	strata := []string{StratumHybrid, StratumClassical, StratumRetrying, StratumFailing}
	var spare []Member
	picked := 0
	for _, s := range strata {
		ms := byStratum[s]
		rng.Shuffle(len(ms), func(i, j int) { ms[i], ms[j] = ms[j], ms[i] })
		n := min(50, len(ms))
		out = append(out, ms[:n]...)
		spare = append(spare, ms[n:]...)
		picked += n
	}
	rng.Shuffle(len(spare), func(i, j int) { spare[i], spare[j] = spare[j], spare[i] })
	for i := 0; picked < 200 && i < len(spare); i++ {
		out = append(out, spare[i])
		picked++
	}
	return out
}

// Sender sends a probe group to a region's queue.
type Sender interface {
	Send(ctx context.Context, region string, g probemsg.Group) error
}

// Resolver looks up a host's IPv4 addresses.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// Shadow is one run to send: an ID (the results' check ID), the queue it
// goes to (production or the candidate) and the probe set.
type Shadow struct {
	RunID    string
	Sender   Sender
	ProbeSet string
	// V1 marks a run on a prober that takes only version 1 groups (Stage 1's,
	// for the first-use baseline). Such a group has no shadow flag, so its
	// result goes under results/, where ingest finds no group with its ID and
	// ignores it; the panel reads it from there.
	V1 bool
}

// GroupBase keeps panel group IDs far above any real probe group's, so a
// result can never be taken for a check's.
const GroupBase = 9_000_000_000_000

// RunIDPrefix starts every panel run ID. Version 1 baselines land under
// results/groups/<region>/<run>/ beside requesters' results, and the admin
// task may read only keys whose run ID has this prefix there. A random UUID
// starts with eight zeros once in 2^32.
const RunIDPrefix = "00000000-"

var runIDRE = regexp.MustCompile(`^00000000-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidRunID reports whether id is a panel run ID.
func ValidRunID(id string) bool { return runIDRE.MatchString(id) }

// NewRunID makes a panel run ID.
func NewRunID() string {
	var b [12]byte
	if _, err := crand.Read(b[:]); err != nil {
		panic(err)
	}
	h := hex.EncodeToString(b[:])
	return RunIDPrefix + h[0:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:24]
}

// ShadowGroup builds the group for one host in one run.
func ShadowGroup(run Shadow, i int, host string, addr netip.Addr, region string, now time.Time) probemsg.Group {
	g := probemsg.Group{V: probemsg.Version, Kind: probemsg.KindProbe, CheckID: run.RunID, GroupID: GroupBase + int64(i), Attempt: 1, Region: region,
		Deadline: now.Add(time.Hour), Addr: addr.String(), Port: 443, ProbeSet: run.ProbeSet, Shadow: true,
		Targets: []probemsg.Target{{EndpointID: int64(i + 1), Host: host, Probes: []string{"P1a", "P1b", "P1c"}}}}
	if run.ProbeSet == probemsg.ProbeSetR01 {
		g.AfterP1 = []string{codecprobe.JobP4, codecprobe.JobDrop, codecprobe.JobDraft}
		g.Targets[0].Probes = []string{"P1a", "P1b", "P1c", codecprobe.JobP4, codecprobe.JobDrop, codecprobe.JobDraft}
	}
	if run.V1 {
		g.V, g.ProbeSet, g.Shadow = probemsg.Version1, "", false
	}
	return g
}

// ResultPrefix is where a run's results are, by region.
func ResultPrefix(run Shadow, region string) string {
	p := "results/groups/" + region + "/" + run.RunID + "/"
	if !run.V1 {
		p = probemsg.ShadowPrefix + p[len("results/"):]
	}
	return p
}

// Send sends each host's group for every run, interleaved per endpoint and
// gap apart, the hosts spread evenly over spread (24 hours for the panel:
// about one handshake every ten seconds). Hosts that do not resolve are
// skipped and reported.
func Send(ctx context.Context, hosts []string, runs []Shadow, region string, resolve Resolver, spread, gap time.Duration, sleep func(time.Duration), logf func(string, ...any)) error {
	slot := time.Duration(0)
	if len(hosts) > 0 {
		slot = spread / time.Duration(len(hosts))
	}
	for i, h := range hosts {
		start := time.Now()
		addrs, err := resolve(ctx, h)
		if err != nil || len(addrs) == 0 {
			logf("%s: no IPv4 address: %v", h, err)
			continue
		}
		for k, run := range runs {
			if k > 0 {
				sleep(gap)
			}
			if err := run.Sender.Send(ctx, region, ShadowGroup(run, i, h, addrs[0], region, time.Now())); err != nil {
				return fmt.Errorf("%s, run %s: %w", h, run.RunID, err)
			}
		}
		if rest := slot - time.Since(start); rest > 0 && i < len(hosts)-1 {
			sleep(rest)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

// CertKey is the results format's key for a certificate: its hex SHA-256.
func CertKey(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}
