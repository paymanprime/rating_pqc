// Package prober is the daemon on every probe host. It takes groups from its
// region's probe-jobs queue, runs them within the conduct limits, and writes
// one result object per group to the results bucket.
//
// It never probes without a deny list less than 24 hours old: while the list
// is stale it takes no messages, and a group whose list goes stale midway is
// abandoned without a result, so the watchdog sends it elsewhere.
package prober

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rating_pqc/probe/aia"
	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/denylist"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/probe/ratelimit"
	"github.com/paymanprime/rating_pqc/probe/record"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

// Version names the prober build; it is recorded in every result and record.
// 2.0.0 is R0.1: job version 2, the codec probes and handshake records.
// 3.0.0 is R1: job version 3, monitoring (SSH, mail, DNSKEY, identity provider).
const Version = "prober-3.0.0"

// Message is a received queue message.
type Message struct {
	Body    string
	Receipt string
}

// Queue is the region's probe-jobs queue.
type Queue interface {
	Receive(ctx context.Context) ([]Message, error)
	Delete(ctx context.Context, receipt string) error
	Extend(ctx context.Context, receipt string, d time.Duration) error
}

// Store writes objects to the results bucket.
type Store interface {
	Put(ctx context.Context, key, contentType string, body []byte) error
	// PutRecord writes a handshake record once, encrypted with the
	// application key; an existing object under the key is the same record.
	PutRecord(ctx context.Context, key string, body []byte) error
}

// Guard is the deny-list guard.
type Guard interface {
	MayProbe(now time.Time) bool
	CheckName(name string, now time.Time) error
	CheckAddr(a netip.Addr, now time.Time) error
	Status(now time.Time) denylist.Status
}

// Prober runs groups.
type Prober struct {
	Region     string
	ProbeHost  string
	SourceAddr string
	Queue      Queue
	Store      Store
	Guard      Guard
	Limiter    *ratelimit.Limiter
	Fetcher    *aia.Fetcher
	Log        *slog.Logger
	// MaxGroups bounds groups handled at once; the limiter bounds handshakes.
	MaxGroups int
	// Monitor configures the Stage 3 monitoring probes.
	Monitor Monitor
	// TLS and Codec override the handshake and hello runners, for tests.
	TLS   *tlsprobe.Prober
	Codec *codecprobe.Runner
	Now   func() time.Time
}

func (p *Prober) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Prober) log() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.Default()
}

// errAbandon means: leave the message for another host or a later attempt.
var errAbandon = errors.New("prober: group abandoned")

// Run takes messages until ctx ends.
func (p *Prober) Run(ctx context.Context) error {
	n := p.MaxGroups
	if n == 0 {
		n = 50
	}
	slots := make(chan struct{}, n)
	var wg sync.WaitGroup
	defer wg.Wait()
	for ctx.Err() == nil {
		if !p.Guard.MayProbe(p.now()) {
			p.log().Warn("deny list stale: probing stopped", "status", p.Guard.Status(p.now()))
			sleep(ctx, 30*time.Second)
			continue
		}
		msgs, err := p.Queue.Receive(ctx)
		if err != nil {
			p.log().Error("receive", "err", err)
			sleep(ctx, 5*time.Second)
			continue
		}
		for _, m := range msgs {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
			wg.Add(1)
			go func(m Message) {
				defer func() { <-slots; wg.Done() }()
				p.handleMessage(ctx, m)
			}(m)
		}
	}
	return ctx.Err()
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

func (p *Prober) handleMessage(ctx context.Context, m Message) {
	hctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { // keep the message invisible while we work
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if err := p.Queue.Extend(hctx, m.Receipt, 5*time.Minute); err != nil {
					p.log().Warn("extend visibility", "err", err)
				}
			case <-hctx.Done():
				return
			}
		}
	}()
	err := p.Handle(hctx, []byte(m.Body))
	switch {
	case errors.Is(err, errAbandon):
		p.log().Warn("group abandoned; message left on the queue", "err", err)
		return
	case err != nil:
		p.log().Error("group failed; message dropped", "err", err)
	}
	if err := p.Queue.Delete(ctx, m.Receipt); err != nil {
		p.log().Error("delete message", "err", err)
	}
}

// Handle runs one group and writes its result. A nil error or a non-abandon
// error means the message is finished with.
func (p *Prober) Handle(ctx context.Context, body []byte) error {
	var g probemsg.Group
	if err := json.Unmarshal(body, &g); err != nil {
		return fmt.Errorf("prober: malformed message: %w", err)
	}
	if err := g.Validate(); err != nil {
		return err
	}
	if p.now().After(g.Deadline) {
		p.log().Info("group past its deadline; dropped", "check", g.CheckID, "group", g.GroupID, "attempt", g.Attempt)
		return nil
	}
	if !p.Guard.MayProbe(p.now()) {
		return fmt.Errorf("%w: deny list stale", errAbandon)
	}
	dctx, cancel := context.WithDeadline(ctx, g.Deadline)
	defer cancel()
	r := probemsg.Result{V: g.V, Kind: g.Kind, CheckID: g.CheckID, GroupID: g.GroupID, Attempt: g.Attempt,
		Region: p.Region, ProbeHost: p.ProbeHost, SourceAddr: p.SourceAddr, StartedAt: p.now().UTC(),
		ProbeVersion: Version, GoVersion: runtime.Version(), DenylistSerial: p.Guard.Status(p.now()).Serial,
		Certs: map[string][]byte{}}
	var err error
	switch g.Kind {
	case probemsg.KindProbe:
		err = p.runProbes(dctx, g, &r)
	case probemsg.KindFetch:
		err = p.runFetches(dctx, g, &r)
	case probemsg.KindMonitor:
		err = p.runMonitor(dctx, g, &r)
	}
	if err != nil {
		return err
	}
	if !p.Guard.MayProbe(p.now()) {
		return fmt.Errorf("%w: deny list went stale during the group", errAbandon)
	}
	r.FinishedAt = p.now().UTC()
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	// The result goes out even if the group's deadline has passed, so the
	// application sees what was measured.
	return p.Store.Put(ctx, probemsg.ResultKeyFor(g, p.Region), "application/json", b)
}

func probeByName(name string) tlsconfig.Probe {
	for _, pr := range tlsconfig.Probes {
		if pr.Name == name {
			return pr
		}
	}
	return tlsconfig.P1a
}

type task struct {
	target probemsg.Target
	probe  string
}

func (p *Prober) runProbes(ctx context.Context, g probemsg.Group, r *probemsg.Result) error {
	addr := netip.MustParseAddr(g.Addr)
	ap := netip.AddrPortFrom(addr, uint16(g.Port))
	now := p.now
	tp := p.TLS
	if tp == nil {
		tp = &tlsprobe.Prober{Dial: tlsprobe.GuardedDial(func(a netip.Addr) error { return p.Guard.CheckAddr(a, now()) }, tlsprobe.DefaultConnectTimeout)}
	}
	// Probes outer, names inner: consecutive connections go to different
	// virtual hosts, so the per-host spacing rarely makes anyone wait.
	var tasks []task
	for _, name := range []string{"P1a", "P1b", "P1c"} {
		for _, t := range g.Targets {
			for _, pr := range t.Probes {
				if pr == name {
					tasks = append(tasks, task{t, pr})
				}
			}
		}
	}
	addrErr := p.Guard.CheckAddr(addr, now()) // the first check, on the DNS answer
	var mu sync.Mutex
	var wg sync.WaitGroup
	var grants []ratelimit.Grant
	record := func(t task, res tlsprobe.Result, capture *tlsprobe.Capture) {
		o := probemsg.Observation{EndpointID: t.target.EndpointID, Result: res}
		if capture != nil {
			if d, err := p.storeRecord(ctx, g, t.target.Host, res, capture); err == nil {
				o.RecordDigest = d
			} else {
				p.log().Warn("record not stored", "err", err)
			}
		}
		for _, der := range res.Chain {
			h := sha256.Sum256(der)
			k := hex.EncodeToString(h[:])
			o.Chain = append(o.Chain, k)
			mu.Lock()
			r.Certs[k] = der
			mu.Unlock()
		}
		if len(res.In)+len(res.Out) > 0 {
			key := probemsg.TranscriptKeyFor(g, t.target.EndpointID, t.probe)
			if err := p.Store.Put(ctx, key, "application/octet-stream", probemsg.EncodeTranscript(res.Out, res.In)); err == nil {
				o.Transcript = key
			} else {
				p.log().Warn("transcript not stored", "err", err)
			}
		}
		mu.Lock()
		r.Observations = append(r.Observations, o)
		mu.Unlock()
	}
	refused := func(t task, err error) tlsprobe.Result {
		out := tlsprobe.GuardRefused
		if errors.Is(err, denylist.ErrOptedOut) {
			out = tlsprobe.Denylisted
		}
		return tlsprobe.Result{Probe: t.probe, Addr: g.Addr, SNI: t.target.Host, StartedAt: now().UTC(), Outcome: out, Error: err.Error(), Flight: tlsprobe.Flight{Alert: -1}}
	}
	for _, t := range tasks {
		if ctx.Err() != nil {
			break
		}
		if errors.Is(addrErr, denylist.ErrNoCurrentList) {
			return fmt.Errorf("%w: %v", errAbandon, addrErr)
		}
		if addrErr != nil {
			record(t, refused(t, addrErr), nil)
			continue
		}
		if err := p.Guard.CheckName(t.target.Host, now()); err != nil {
			if errors.Is(err, denylist.ErrNoCurrentList) {
				return fmt.Errorf("%w: %v", errAbandon, err)
			}
			record(t, refused(t, err), nil)
			continue
		}
		release, err := p.Limiter.Acquire(ctx, ap, t.target.Host, g.CDN)
		if err != nil {
			break // deadline: what was measured is reported
		}
		grants = append(grants, ratelimit.Grant{At: now(), Addr: ap, SNI: t.target.Host, CDN: g.CDN})
		wg.Add(1)
		go func(t task) {
			defer wg.Done()
			tg := tlsprobe.Target{Addr: addr, Port: uint16(g.Port), SNI: t.target.Host}
			var res tlsprobe.Result
			var capture *tlsprobe.Capture
			if g.Record && t.probe == "P1a" {
				res, capture = tp.RunRecorded(ctx, probeByName(t.probe), tg)
			} else {
				res = tp.Run(ctx, probeByName(t.probe), tg)
			}
			release()
			record(t, res, capture)
		}(t)
	}
	wg.Wait()
	if g.V >= probemsg.Version && addrErr == nil {
		more, err := p.runCodec(ctx, g, addr, ap, r)
		grants = append(grants, more...)
		if err != nil {
			return err
		}
	}
	r.Peaks = ratelimit.Peaks(grants)
	sort.Slice(r.Codec, func(i, j int) bool {
		a, b := r.Codec[i], r.Codec[j]
		if a.EndpointID != b.EndpointID {
			return a.EndpointID < b.EndpointID
		}
		return a.StartedAt.Before(b.StartedAt)
	})
	sort.Slice(r.Observations, func(i, j int) bool {
		a, b := r.Observations[i], r.Observations[j]
		if a.EndpointID != b.EndpointID {
			return a.EndpointID < b.EndpointID
		}
		return a.Probe < b.Probe
	})
	return nil
}

// runCodec sends the codec hellos (P4, P6) and runs P2, after the P1
// handshakes: a probe listed in after_p1 runs for a target only if one of its
// P1 handshakes completed in this group, so unreachable endpoints cost no
// extra connections. Every connection passes the same guard and limiter.
func (p *Prober) runCodec(ctx context.Context, g probemsg.Group, addr netip.Addr, ap netip.AddrPort, r *probemsg.Result) ([]ratelimit.Grant, error) {
	now := p.now
	cr := p.Codec
	if cr == nil {
		cr = &codecprobe.Runner{Dial: tlsprobe.GuardedDial(func(a netip.Addr) error { return p.Guard.CheckAddr(a, now()) }, codecprobe.DefaultConnectTimeout)}
	}
	completed := map[int64]bool{}
	for _, o := range r.Observations {
		if o.Outcome == tlsprobe.OK {
			completed[o.EndpointID] = true
		}
	}
	after := map[string]bool{}
	for _, a := range g.AfterP1 {
		after[a] = true
	}
	type hello struct {
		target probemsg.Target
		name   string
	}
	var hellos []hello
	var p2 []probemsg.Target
	byName := map[string][]probemsg.Target{}
	var order []string
	for _, t := range g.Targets {
		var jobs []string
		for _, pr := range t.Probes {
			if !codecprobe.Known(pr) || (after[pr] && !completed[t.EndpointID]) {
				continue
			}
			if pr == codecprobe.JobP2 {
				p2 = append(p2, t)
				continue
			}
			jobs = append(jobs, pr)
		}
		for _, n := range codecprobe.Hellos(jobs) {
			if _, ok := byName[n]; !ok {
				order = append(order, n)
			}
			byName[n] = append(byName[n], t)
		}
	}
	for _, n := range order { // hellos outer, names inner, as for P1
		for _, t := range byName[n] {
			hellos = append(hellos, hello{t, n})
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var grants []ratelimit.Grant
	acquire := func(ctx context.Context, host string) (func(), error) {
		if err := p.Guard.CheckName(host, now()); err != nil {
			return nil, err
		}
		release, err := p.Limiter.Acquire(ctx, ap, host, g.CDN)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		grants = append(grants, ratelimit.Grant{At: now(), Addr: ap, SNI: host, CDN: g.CDN})
		mu.Unlock()
		return release, nil
	}
	for _, h := range hellos {
		if ctx.Err() != nil {
			break
		}
		release, err := acquire(ctx, h.target.Host)
		if errors.Is(err, denylist.ErrNoCurrentList) {
			return grants, fmt.Errorf("%w: %v", errAbandon, err)
		}
		if err != nil {
			continue // opted out since P1, or the deadline: nothing sent
		}
		wg.Add(1)
		go func(h hello) {
			defer wg.Done()
			o := cr.Run(ctx, h.name, tlsprobe.Target{Addr: addr, Port: uint16(g.Port), SNI: h.target.Host})
			release()
			mu.Lock()
			r.Codec = append(r.Codec, probemsg.CodecObs{EndpointID: h.target.EndpointID, Observation: o})
			mu.Unlock()
		}(h)
	}
	wg.Wait()
	for _, t := range p2 { // P2 is adaptive: one group's retry depends on its first answer
		obs, sup := cr.RunP2(ctx, tlsprobe.Target{Addr: addr, Port: uint16(g.Port), SNI: t.Host},
			func(ctx context.Context) (func(), error) { return acquire(ctx, t.Host) })
		for _, o := range obs {
			r.Codec = append(r.Codec, probemsg.CodecObs{EndpointID: t.EndpointID, Observation: o})
		}
		r.P2 = append(r.P2, probemsg.P2Result{EndpointID: t.EndpointID, Groups: sup})
	}
	return grants, nil
}

// storeRecord writes P1a's handshake record and returns its digest.
func (p *Prober) storeRecord(ctx context.Context, g probemsg.Group, host string, res tlsprobe.Result, c *tlsprobe.Capture) (string, error) {
	rec := &record.Record{
		Target:   record.Target{Host: host, Addr: g.Addr, Port: g.Port, Region: p.Region, ProberVersion: Version, ObservedAt: res.StartedAt},
		Claim:    record.Claim{Group: res.CurveID, Version: res.Version, Chain: record.ChainFingerprint(res.Chain)},
		ToServer: c.ToServer, ToClient: c.ToClient, KeyLog: c.KeyLog,
	}
	b, digest, err := rec.Encode()
	if err != nil {
		return "", err
	}
	return digest, p.Store.PutRecord(ctx, record.Key(record.KindFree, digest), b)
}

func (p *Prober) runFetches(ctx context.Context, g probemsg.Group, r *probemsg.Result) error {
	stop := map[string]bool{}
	for _, s := range g.StopSubjects {
		stop[strings.ToLower(s)] = true
	}
	for _, f := range g.Fetches {
		if err := p.Guard.CheckName(f.Host, p.now()); err != nil {
			if errors.Is(err, denylist.ErrNoCurrentList) {
				return fmt.Errorf("%w: %v", errAbandon, err)
			}
			r.Fetched = append(r.Fetched, probemsg.Fetched{EndpointID: f.EndpointID, Error: err.Error()})
			continue
		}
		queue := append([]string{}, f.URLs...)
		for done := 0; len(queue) > 0 && done < aia.MaxFetchesPerEndpoint && ctx.Err() == nil; done++ {
			u := queue[0]
			queue = queue[1:]
			fr := probemsg.Fetched{EndpointID: f.EndpointID, URL: u}
			ders, err := p.Fetcher.Fetch(ctx, u)
			if err != nil {
				fr.Error = err.Error()
			}
			for _, der := range ders {
				h := sha256.Sum256(der)
				k := hex.EncodeToString(h[:])
				fr.Certs = append(fr.Certs, k)
				r.Certs[k] = der
				// Chase one level further when the fetched certificate's
				// issuer is still not an anchor's subject.
				if c, err := x509.ParseCertificate(der); err == nil && string(c.RawIssuer) != string(c.RawSubject) {
					ih := sha256.Sum256(c.RawIssuer)
					if !stop[hex.EncodeToString(ih[:])] {
						for _, next := range c.IssuingCertificateURL {
							if strings.HasPrefix(next, "http://") || strings.HasPrefix(next, "https://") {
								queue = append(queue, next)
								break
							}
						}
					}
				}
			}
			r.Fetched = append(r.Fetched, fr)
		}
	}
	return nil
}
