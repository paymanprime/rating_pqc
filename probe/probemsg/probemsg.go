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

	"github.com/paymanprime/rating_pqc/probe/ratelimit"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

// Version of the formats.
const Version = 1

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

// Validate checks a group before a probe host acts on it.
func (g Group) Validate() error {
	if g.V != Version {
		return fmt.Errorf("probemsg: version %d", g.V)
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
			if len(t.Probes) == 0 || len(t.Probes) > 3 {
				return fmt.Errorf("probemsg: %d probes for %s", len(t.Probes), t.Host)
			}
			for _, p := range t.Probes {
				if p != "P1a" && p != "P1b" && p != "P1c" {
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
	Fetched      []Fetched     `json:"fetched,omitempty"`
	// Certs holds every certificate once, keyed by hex SHA-256.
	Certs map[string][]byte `json:"certs,omitempty"`
	// Peaks summarises the limiter log for this group (T-05).
	Peaks ratelimit.Peak `json:"peaks"`
}

// Observation is one handshake.
type Observation struct {
	EndpointID int64 `json:"endpoint_id"`
	tlsprobe.Result
	Chain      []string `json:"chain,omitempty"`      // hex SHA-256 of each certificate, as sent
	Transcript string   `json:"transcript,omitempty"` // object key
}

// Fetched is one issuer fetch.
type Fetched struct {
	EndpointID int64    `json:"endpoint_id"`
	URL        string   `json:"url"`
	Certs      []string `json:"certs,omitempty"` // hex SHA-256
	Error      string   `json:"error,omitempty"`
}

// Keys in the results bucket. Probe hosts may only write under results/;
// S3 events are raised for results/groups/ only.
func ResultKey(region, checkID string, groupID int64, attempt int) string {
	return fmt.Sprintf("results/groups/%s/%s/%d-%d.json", region, checkID, groupID, attempt)
}

// TranscriptKey is where one handshake's transcript goes.
func TranscriptKey(checkID string, groupID int64, attempt int, endpointID int64, probe, addr string) string {
	return fmt.Sprintf("results/transcripts/%s/%d-%d/%d-%s-%s.bin", checkID, groupID, attempt, endpointID, probe, addr)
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
