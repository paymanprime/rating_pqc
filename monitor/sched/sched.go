// Package sched plans each day's monitoring jobs. It is deterministic: the
// plan for an endpoint and a day depends only on their identifiers, so any
// scheduler replica produces the same jobs and a restart duplicates nothing.
package sched

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sort"
	"time"
)

// Conduct limits from the 5 December plan and Stage 1.
const (
	DailyCap      = 30  // connections a day per endpoint, all probes and regions together
	ReprobeBudget = 6   // kept free each day for re-probes when a class changes
	Spacing       = 600 // seconds between one endpoint's planned jobs
)

var Regions = []string{"us-east-1", "us-west-2", "eu-central-1"}

// P2Groups are enumerated one or two a day, so the week covers all twelve.
var P2Groups = []string{"X25519", "P-256", "P-384", "P-521", "ffdhe2048", "ffdhe3072", "MLKEM768", "MLKEM1024",
	"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519Kyber768Draft00"}

type Kind int

const (
	TLS Kind = iota
	SSH
	Mail
)

type Endpoint struct {
	ID   string
	Kind Kind
}

// Job is one planned connection (or, for P4 and P6, one short burst counted
// connection by connection in Conns).
type Job struct {
	Endpoint, Probe, Region, Arg string
	At                           time.Time
	Conns                        int
}

func h(parts ...string) uint64 {
	s := sha256.New()
	for _, p := range parts {
		s.Write([]byte(p))
		s.Write([]byte{0})
	}
	return binary.BigEndian.Uint64(s.Sum(nil))
}

// dayIndex counts days since 2027-01-01 UTC, so weekly and 28-day cycles are stable.
func dayIndex(d time.Time) int {
	return int(d.UTC().Truncate(24*time.Hour).Sub(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)).Hours() / 24)
}

func mod(a, n int) int { return ((a % n) + n) % n }

// Plan returns the jobs for one endpoint on one UTC day.
func Plan(e Endpoint, day time.Time) []Job {
	d := dayIndex(day)
	var js []Job
	add := func(probe, region, arg string, conns int) {
		js = append(js, Job{Endpoint: e.ID, Probe: probe, Region: region, Arg: arg, Conns: conns})
	}
	switch e.Kind {
	case TLS:
		for _, r := range Regions {
			add("P1a", r, "", 1)
		}
		r := Regions[mod(d, len(Regions))]
		add("P1b", r, "", 1)
		add("P1c", r, "", 1)
		if mod(d, 7) == int(h(e.ID, "P4")%7) {
			add("P4", Regions[mod(d+1, len(Regions))], "", 4)
		}
		off := int(h(e.ID, "P2") % 7)
		for i, g := range P2Groups { // group i on weekday (off+i) mod 7
			if mod(d, 7) == mod(off+i, 7) {
				add("P2", Regions[mod(d+2, len(Regions))], g, 1)
			}
		}
		if mod(d, 28) == int(h(e.ID, "P6")%28) {
			add("P6", r, "drop,draft,tls12", 3)
		}
	case SSH:
		add("SSH", Regions[mod(d, len(Regions))], "", 1)
	case Mail:
		add("MX", Regions[mod(d, len(Regions))], "", 1)
	}
	// Spread over the day: a start chosen from the identifiers, then one job
	// every ten minutes, never wrapping past midnight.
	n := len(js)
	room := 86400 - Spacing*(DailyCap-ReprobeBudget)
	t0 := int(h(e.ID, fmt.Sprint(d)) % uint64(room))
	base := day.UTC().Truncate(24 * time.Hour)
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(a, b int) bool { // a fixed but scrambled order, so regions alternate
		return h(e.ID, js[order[a]].Probe, js[order[a]].Region, js[order[a]].Arg) < h(e.ID, js[order[b]].Probe, js[order[b]].Region, js[order[b]].Arg)
	})
	for k, i := range order {
		js[i].At = base.Add(time.Duration(t0+k*Spacing) * time.Second)
	}
	return js
}

// Conns totals a plan's connections.
func Conns(js []Job) int {
	n := 0
	for _, j := range js {
		n += j.Conns
	}
	return n
}
