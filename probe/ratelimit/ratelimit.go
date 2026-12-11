// Package ratelimit enforces the Stage 1 conduct limits on one probe host
// (plan, table "Stage 1 rate limits"):
//
//	per virtual host (address, port and SNI)        1 new connection a second
//	per address and port                            10 a second
//	per address and port inside a published CDN range 50 a second
//	per probe host                                  200 handshakes in flight
//
// The limits are kept as minimum spacing between connection starts, which is
// stricter than a token bucket with a burst. A slot is reserved only once the
// in-flight permit is held, and the next slot is measured from the moment the
// connection actually starts, so no wait after the reservation can squeeze
// two connections together. The probe-jobs queues are FIFO queues whose
// message group is the destination address, so one host at a time handles an
// address in each region and this limiter sees all traffic to it.
package ratelimit

import (
	"context"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Limits are minimum spacings and the in-flight ceiling.
type Limits struct {
	PerVHost   time.Duration
	PerAddr    time.Duration
	PerCDNAddr time.Duration
	InFlight   int
}

// Default is the plan's table.
var Default = Limits{PerVHost: time.Second, PerAddr: 100 * time.Millisecond, PerCDNAddr: 20 * time.Millisecond, InFlight: 200}

// Grant records one connection start, for the limiter log (T-05).
type Grant struct {
	At   time.Time      `json:"at"`
	Addr netip.AddrPort `json:"addr"`
	SNI  string         `json:"sni"`
	CDN  bool           `json:"cdn,omitempty"`
}

// Limiter is safe for concurrent use.
type Limiter struct {
	lim Limits
	sem chan struct{}
	// OnGrant, if set, is called for every connection start.
	OnGrant func(Grant)

	mu    sync.Mutex
	vhost map[string]time.Time // next allowed start
	addr  map[netip.AddrPort]time.Time
	sweep time.Time
}

// New returns a limiter.
func New(l Limits) *Limiter {
	return &Limiter{lim: l, sem: make(chan struct{}, l.InFlight), vhost: map[string]time.Time{}, addr: map[netip.AddrPort]time.Time{}}
}

func vhostKey(a netip.AddrPort, sni string) string { return a.String() + "|" + sni }

// Acquire waits until a connection to the virtual host may start, then
// returns a release function to call when the handshake is over.
func (l *Limiter) Acquire(ctx context.Context, a netip.AddrPort, sni string, cdn bool) (func(), error) {
	select {
	case l.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	release := func() { <-l.sem }
	spacing := l.lim.PerAddr
	if cdn {
		spacing = l.lim.PerCDNAddr
	}
	vk := vhostKey(a, sni)
	for {
		l.mu.Lock()
		now := time.Now()
		next := l.vhost[vk]
		if t := l.addr[a]; t.After(next) {
			next = t
		}
		if !next.After(now) {
			l.vhost[vk] = now.Add(l.lim.PerVHost)
			l.addr[a] = now.Add(spacing)
			l.gc(now)
			l.mu.Unlock()
			if l.OnGrant != nil {
				l.OnGrant(Grant{At: now, Addr: a, SNI: sni, CDN: cdn})
			}
			return release, nil
		}
		l.mu.Unlock()
		t := time.NewTimer(next.Sub(now))
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			release()
			return nil, ctx.Err()
		}
	}
}

// gc drops entries whose spacing has long passed. Called with mu held.
func (l *Limiter) gc(now time.Time) {
	if now.Sub(l.sweep) < time.Minute {
		return
	}
	l.sweep = now
	for k, t := range l.vhost {
		if now.Sub(t) > time.Minute {
			delete(l.vhost, k)
		}
	}
	for k, t := range l.addr {
		if now.Sub(t) > time.Minute {
			delete(l.addr, k)
		}
	}
}

// Peak is the most connection starts seen in any window of one second.
type Peak struct {
	VHost     int    `json:"vhost"`
	VHostKey  string `json:"vhost_key,omitempty"`
	Addr      int    `json:"addr"`
	AddrKey   string `json:"addr_key,omitempty"`
	CDNAddr   int    `json:"cdn_addr"`
	Grants    int    `json:"grants"`
	WindowSec int    `json:"window_sec"`
}

// Peaks computes the busiest one-second window per virtual host and per
// address from a limiter log, separately for CDN addresses.
func Peaks(gs []Grant) Peak {
	p := Peak{Grants: len(gs), WindowSec: 1}
	byV, byA, byC := map[string][]time.Time{}, map[string][]time.Time{}, map[string][]time.Time{}
	for _, g := range gs {
		byV[vhostKey(g.Addr, g.SNI)] = append(byV[vhostKey(g.Addr, g.SNI)], g.At)
		if g.CDN {
			byC[g.Addr.String()] = append(byC[g.Addr.String()], g.At)
		} else {
			byA[g.Addr.String()] = append(byA[g.Addr.String()], g.At)
		}
	}
	for k, ts := range byV {
		if n := peak(ts); n > p.VHost {
			p.VHost, p.VHostKey = n, k
		}
	}
	for k, ts := range byA {
		if n := peak(ts); n > p.Addr {
			p.Addr, p.AddrKey = n, k
		}
	}
	for _, ts := range byC {
		if n := peak(ts); n > p.CDNAddr {
			p.CDNAddr = n
		}
	}
	return p
}

// peak is the largest number of times in any half-open window [t, t+1s).
func peak(ts []time.Time) int {
	sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
	best, j := 0, 0
	for i := range ts {
		for ts[i].Sub(ts[j]) >= time.Second {
			j++
		}
		if n := i - j + 1; n > best {
			best = n
		}
	}
	return best
}
