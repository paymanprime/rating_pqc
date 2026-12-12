// Package probemsg defines what crosses between the application account and
// the probe hosts: a Group on an SQS queue going out, and a Result object in
// the results bucket coming back (Stage 1 plan, "Jobs and queues").
//
// A group carries the check ID, group ID, attempt, the destination address,
// the host names behind it, the probes to run and a deadline. It carries no
// email address and nothing else about the requester.
package probemsg

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"time"

	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/ratelimit"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

// Versions of the formats. Version 2 (Stage 2 plan, Appendix "Probe job")
// adds the codec probes, the record and shadow flags and the probe set; the
// prober accepts both for one release, so groups in flight across a deploy
// finish with the version they started with.
const (
	Version  = 2
	Version1 = 1
)

// Probe sets: the free check's probes before and after R0.1.
const (
	ProbeSetR0  = "r0"   // P1a, P1b, P1c
	ProbeSetR01 = "r0.1" // adds P4 and the drop and draft tests
)

// Group kinds.
const (
	KindProbe = "probe" // handshakes against one address
	KindFetch = "fetch" // issuer-certificate fetches for endpoints with no valid path
)

// Bounds a probe host enforces on any message.
const (
	MaxTargets = 1500
	MaxFetches = 500
)

// Group is one SQS message.
type Group struct {
	V        int       `json:"v"`
	Kind     string    `json:"kind"`
	CheckID  string    `json:"check_id"`
	GroupID  int64     `json:"group_id"`
	Attempt  int       `json:"attempt"`
	Region   string    `json:"region"`
	Deadline time.Time `json:"deadline"`
	// Probe groups: one destination address, the names behind it, and
	// whether the address is in a published CDN range.
	Addr    string   `json:"addr,omitempty"`
	Port    int      `json:"port,omitempty"`
	CDN     bool     `json:"cdn,omitempty"`
	Targets []Target `json:"targets,omitempty"`
	// Fetch groups: issuer URLs per endpoint, and the SHA-256 of every
	// anchor subject (hex), at which the fetcher stops chasing URLs.
	Fetches      []Fetch  `json:"fetches,omitempty"`
	StopSubjects []string `json:"stop_subjects,omitempty"`

	// Version 2.
	ProbeSet string   `json:"probe_set,omitempty"`
	AfterP1  []string `json:"after_p1,omitempty"` // run for a target only if one of its P1 handshakes completed
	Record   bool     `json:"record,omitempty"`   // keep P1a's bytes and handshake secrets
	Shadow   bool     `json:"shadow,omitempty"`   // write to results-shadow/, never to reports

	// Version 3, kind monitor: one target and its due jobs.
	Mon *MonTarget `json:"mon,omitempty"`
}

// Target is one name to probe at the group's address.
type Target struct {
	EndpointID int64    `json:"endpoint_id"`
	Host       string   `json:"host"`
	Probes     []string `json:"probes"`
}

// Fetch is one endpoint's issuer URLs, nearest the leaf first.
type Fetch struct {
	EndpointID int64    `json:"endpoint_id"`
	Host       string   `json:"host"`
	URLs       []string `json:"urls"`
}

var hostRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// p1Probes are the Stage 1 probes, the only ones a version 1 group may list.
var p1Probes = map[string]bool{"P1a": true, "P1b": true, "P1c": true}

// MaxProbes bounds a target's probe list: P1a, P1b, P1c and the five codec probes.
const MaxProbes = 8

func knownProbe(v int, p string) bool {
	if p1Probes[p] {
		return true
	}
	return v >= Version && codecprobe.Known(p)
}

// Validate checks a group before a probe host acts on it. A group naming a
// probe this version does not run is refused.
func (g Group) Validate() error {
	if g.Kind == KindMonitor {
		if g.CheckID != MonitorID || g.GroupID <= 0 || g.Attempt < 1 || g.Deadline.IsZero() || len(g.Targets) > 0 || len(g.Fetches) > 0 {
			return errors.New("probemsg: monitor group identifiers")
		}
		return g.validateMonitor()
	}
	if g.Mon != nil {
		return errors.New("probemsg: a monitor target in a group of another kind")
	}
	if g.V != Version && g.V != Version1 {
		return fmt.Errorf("probemsg: version %d", g.V)
	}
	if g.V == Version1 && (g.ProbeSet != "" || len(g.AfterP1) > 0 || g.Record || g.Shadow) {
		return errors.New("probemsg: version 2 fields in a version 1 group")
	}
	for _, p := range g.AfterP1 {
		if !knownProbe(g.V, p) || p1Probes[p] {
			return fmt.Errorf("probemsg: after_p1 probe %q", p)
		}
	}
	if g.CheckID == "" || g.GroupID <= 0 || g.Attempt < 1 || g.Deadline.IsZero() {
		return errors.New("probemsg: missing identifiers or deadline")
	}
	switch g.Kind {
	case KindProbe:
		a, err := netip.ParseAddr(g.Addr)
		if err != nil || !a.Is4() {
			return fmt.Errorf("probemsg: address %q", g.Addr)
		}
		if g.Port != 443 {
			return fmt.Errorf("probemsg: port %d", g.Port)
		}
		if len(g.Targets) == 0 || len(g.Targets) > MaxTargets {
			return fmt.Errorf("probemsg: %d targets", len(g.Targets))
		}
		for _, t := range g.Targets {
			if !hostRE.MatchString(t.Host) || len(t.Host) > 253 {
				return fmt.Errorf("probemsg: host %q", t.Host)
			}
			if len(t.Probes) == 0 || len(t.Probes) > MaxProbes {
				return fmt.Errorf("probemsg: %d probes for %s", len(t.Probes), t.Host)
			}
			for _, p := range t.Probes {
				if !knownProbe(g.V, p) {
					return fmt.Errorf("probemsg: probe %q", p)
				}
			}
		}
	case KindFetch:
		if len(g.Fetches) == 0 || len(g.Fetches) > MaxFetches {
			return fmt.Errorf("probemsg: %d fetches", len(g.Fetches))
		}
		for _, f := range g.Fetches {
			if len(f.URLs) == 0 || len(f.URLs) > 2 {
				return fmt.Errorf("probemsg: %d URLs for endpoint %d", len(f.URLs), f.EndpointID)
			}
		}
	default:
		return fmt.Errorf("probemsg: kind %q", g.Kind)
	}
	return nil
}

// Result is the object a probe host writes for one group.
type Result struct {
	V          int       `json:"v"`
	Kind       string    `json:"kind"`
	CheckID    string    `json:"check_id"`
	GroupID    int64     `json:"group_id"`
	Attempt    int       `json:"attempt"`
	Region     string    `json:"region"`
	ProbeHost  string    `json:"probe_host"`
	SourceAddr string    `json:"source_addr"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	// Versions in force on the host.
	ProbeVersion   string `json:"probe_version"`
	GoVersion      string `json:"go_version"`
	DenylistSerial uint64 `json:"denylist_serial"`

	Observations []Observation `json:"observations,omitempty"`
	Codec        []CodecObs    `json:"codec,omitempty"` // version 2: one per hello sent
	P2           []P2Result    `json:"p2,omitempty"`    // version 2: group enumeration, when asked for
	Fetched      []Fetched     `json:"fetched,omitempty"`
	// Certs holds every certificate once, keyed by hex SHA-256.
	Certs map[string][]byte `json:"certs,omitempty"`
	// Peaks summarises the limiter log for this group (T-05).
	Peaks ratelimit.Peak `json:"peaks"`

	Monitor []MonObs `json:"monitor,omitempty"` // version 3, kind monitor
}

// Observation is one handshake.
type Observation struct {
	EndpointID int64 `json:"endpoint_id"`
	tlsprobe.Result
	Chain        []string `json:"chain,omitempty"`         // hex SHA-256 of each certificate, as sent
	Transcript   string   `json:"transcript,omitempty"`    // object key
	RecordDigest string   `json:"record_digest,omitempty"` // version 2: the handshake record, when kept
}

// CodecObs is one codec hello (P4, P6, P2) and its answer.
type CodecObs struct {
	EndpointID int64 `json:"endpoint_id"`
	codecprobe.Observation
}

// P2Result is group enumeration for one endpoint.
type P2Result struct {
	EndpointID int64                     `json:"endpoint_id"`
	Groups     []codecprobe.GroupSupport `json:"groups"`
}

// Fetched is one issuer fetch.
type Fetched struct {
	EndpointID int64    `json:"endpoint_id"`
	URL        string   `json:"url"`
	Certs      []string `json:"certs,omitempty"` // hex SHA-256
	Error      string   `json:"error,omitempty"`
}

// Keys in the results bucket. Probe hosts may only write under results/,
// results-shadow/ and records/; S3 events are raised for results/groups/
// only, so shadow results (the regression panel, V1(b)) never reach a report.
func ResultKey(region, checkID string, groupID int64, attempt int) string {
	return fmt.Sprintf("results/groups/%s/%s/%d-%d.json", region, checkID, groupID, attempt)
}

// ShadowPrefix holds shadow runs' results; the report renderer cannot read it.
const ShadowPrefix = "results-shadow/"

// ResultKeyFor is ResultKey, under results-shadow/ for a shadow group.
func ResultKeyFor(g Group, region string) string {
	if g.Kind == KindMonitor {
		return MonitorResultKey(region, g.Deadline, g.GroupID, g.Attempt)
	}
	k := ResultKey(region, g.CheckID, g.GroupID, g.Attempt)
	if g.Shadow {
		return ShadowPrefix + k[len("results/"):]
	}
	return k
}

// TranscriptKey is where one handshake's transcript goes.
func TranscriptKey(checkID string, groupID int64, attempt int, endpointID int64, probe, addr string) string {
	return fmt.Sprintf("results/transcripts/%s/%d-%d/%d-%s-%s.bin", checkID, groupID, attempt, endpointID, probe, addr)
}

// TranscriptKeyFor is TranscriptKey, under results-shadow/ for a shadow group.
func TranscriptKeyFor(g Group, endpointID int64, probe string) string {
	k := TranscriptKey(g.CheckID, g.GroupID, g.Attempt, endpointID, probe, g.Addr)
	if g.Shadow {
		return ShadowPrefix + k[len("results/"):]
	}
	return k
}

var resultKeyRE = regexp.MustCompile(`^results/groups/([a-z0-9-]+)/([0-9a-f-]{36})/([0-9]+)-([0-9]+)\.json$`)

// ParseResultKey splits a result key. Ingest refuses an object whose key
// does not match the identifiers inside it.
func ParseResultKey(key string) (region, checkID string, groupID int64, attempt int, err error) {
	m := resultKeyRE.FindStringSubmatch(key)
	if m == nil {
		return "", "", 0, 0, fmt.Errorf("probemsg: result key %q", key)
	}
	_, err = fmt.Sscan(m[3], &groupID)
	if err == nil {
		_, err = fmt.Sscan(m[4], &attempt)
	}
	return m[1], m[2], groupID, attempt, err
}

// EncodeTranscript packs both directions: a 4-byte big-endian length of the
// client's bytes, the client's bytes, then the server's bytes.
func EncodeTranscript(out, in []byte) []byte {
	b := make([]byte, 4, 4+len(out)+len(in))
	b[0], b[1], b[2], b[3] = byte(len(out)>>24), byte(len(out)>>16), byte(len(out)>>8), byte(len(out))
	return append(append(b, out...), in...)
}

// DecodeTranscript reverses EncodeTranscript.
func DecodeTranscript(b []byte) (out, in []byte, err error) {
	if len(b) < 4 {
		return nil, nil, errors.New("probemsg: short transcript")
	}
	n := int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if n > len(b)-4 {
		return nil, nil, errors.New("probemsg: bad transcript length")
	}
	return b[4 : 4+n], b[4+n:], nil
}
