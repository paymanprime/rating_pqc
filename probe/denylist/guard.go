package denylist

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/paymanprime/rating_pqc/probe/guard"
	"github.com/paymanprime/rating_pqc/probe/optout"
)

// Errors a probe sees from the guard.
var (
	// ErrNoCurrentList: the host has no list less than 24 hours old, so it may
	// not probe anything (fail closed).
	ErrNoCurrentList = errors.New("deny list: no list less than 24 hours old; probing stopped")
	// ErrOptedOut: the target is covered by an opt-out.
	ErrOptedOut = errors.New("deny list: target has opted out")
)

// Guard holds the newest accepted list on a probe host and answers whether a
// name or address may be probed.
type Guard struct {
	pub *ecdsa.PublicKey

	mu       sync.RWMutex
	cur      *List
	hosts    map[string]bool
	domains  map[string]bool
	prefixes []netip.Prefix
	lastErr  error
	lastTry  time.Time
}

// NewGuard returns a guard that trusts lists signed by pub. It starts with no
// list, so it refuses everything until the first good fetch.
func NewGuard(pub *ecdsa.PublicKey) *Guard { return &Guard{pub: pub} }

// Update verifies a fetched Signed object. On any failure the last good list
// stays in force and the error is returned.
func (g *Guard) Update(signed []byte, now time.Time) error {
	var s Signed
	err := json.Unmarshal(signed, &s)
	var l *List
	if err == nil {
		l, err = Accept(s.List, s.Signature, g.pub, g.serial(), now)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.lastTry, g.lastErr = now, err
	if err != nil {
		return err
	}
	hosts, domains := map[string]bool{}, map[string]bool{}
	var prefixes []netip.Prefix
	for _, e := range l.Entries {
		switch e.Type {
		case optout.Host:
			hosts[e.Value] = true
		case optout.Domain:
			domains[e.Value] = true
		case optout.Prefix:
			prefixes = append(prefixes, netip.MustParsePrefix(e.Value)) // validated by Accept
		}
	}
	g.cur, g.hosts, g.domains, g.prefixes = l, hosts, domains, prefixes
	return nil
}

func (g *Guard) serial() uint64 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.cur == nil {
		return 0
	}
	return g.cur.Serial
}

// MayProbe is false once the newest accepted list is more than 24 hours old.
func (g *Guard) MayProbe(now time.Time) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.cur != nil && now.Sub(g.cur.IssuedAt) <= MaxAge
}

// CheckName refuses a name covered by a host or domain entry. Probes call it
// before resolving a name.
func (g *Guard) CheckName(name string, now time.Time) error {
	if !g.MayProbe(now) {
		return ErrNoCurrentList
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if matchName(g.hosts, g.domains, name) {
		return fmt.Errorf("%w: %s", ErrOptedOut, name)
	}
	return nil
}

// CheckAddr refuses special-purpose addresses and opted-out prefixes. Probes call
// it on every resolved address and again in the dialer.
func (g *Guard) CheckAddr(a netip.Addr, now time.Time) error {
	if !g.MayProbe(now) {
		return ErrNoCurrentList
	}
	g.mu.RLock()
	p := g.prefixes
	g.mu.RUnlock()
	if err := guard.Check(a, p...); err != nil {
		for _, x := range p {
			if x.Contains(a.Unmap()) {
				return fmt.Errorf("%w: %s is in %s", ErrOptedOut, a, x)
			}
		}
		return err
	}
	return nil
}

// Status describes the guard for health checks and alarms.
type Status struct {
	Serial    uint64    `json:"serial"`
	IssuedAt  time.Time `json:"issued_at"`
	AgeSecs   float64   `json:"age_seconds"`
	MayProbe  bool      `json:"may_probe"`
	LastTry   time.Time `json:"last_try"`
	LastError string    `json:"last_error,omitempty"`
}

// Status reports the current list and the result of the last fetch.
func (g *Guard) Status(now time.Time) Status {
	g.mu.RLock()
	defer g.mu.RUnlock()
	s := Status{LastTry: g.lastTry, MayProbe: g.cur != nil && now.Sub(g.cur.IssuedAt) <= MaxAge}
	if g.cur != nil {
		s.Serial, s.IssuedAt, s.AgeSecs = g.cur.Serial, g.cur.IssuedAt, now.Sub(g.cur.IssuedAt).Seconds()
	}
	if g.lastErr != nil {
		s.LastError = g.lastErr.Error()
	}
	return s
}

// Run fetches the list every interval until ctx ends. onStale is called on each
// round in which the host may not probe, so the caller can raise an alarm.
func (g *Guard) Run(ctx context.Context, fetch func(context.Context) ([]byte, error), every time.Duration, onStale func(Status)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		b, err := fetch(ctx)
		now := time.Now()
		if err == nil {
			_ = g.Update(b, now)
		} else {
			g.mu.Lock()
			g.lastTry, g.lastErr = now, err
			g.mu.Unlock()
		}
		if st := g.Status(now); !st.MayProbe && onStale != nil {
			onStale(st)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
