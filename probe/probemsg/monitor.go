package probemsg

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"time"

	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/dnskey"
	"github.com/paymanprime/rating_pqc/probe/oidcprobe"
	"github.com/paymanprime/rating_pqc/probe/sshprobe"
)

// Version 3 (Stage 3) adds monitoring: a group of kind "monitor" names one
// target and the probes due for it now from this region. A probe host that
// runs version 3 still accepts versions 1 and 2.
const (
	Version3    = 3
	KindMonitor = "monitor"
	MonitorID   = "monitor" // the CheckID of every monitor group
)

// Monitoring protocols, as pqr.target names them.
const (
	ProtoTLS    = "tls"
	ProtoSSH    = "ssh"
	ProtoSMTP   = "smtp"
	ProtoDNSSEC = "dnssec"
	ProtoOIDC   = "oidc"
)

// Monitoring probes beyond the TLS and codec ones.
const (
	ProbeSSH    = "SSH"
	ProbeMX     = "MX"
	ProbeDNSKEY = "DNSKEY"
	ProbeOIDC   = "OIDC"
)

// ArgRecord asks P1a to keep its handshake record (Stage 4: a dispute's
// re-measurement hands the supplier its own server's signature).
const ArgRecord = "record"

// MaxMonJobs bounds one monitor group's jobs.
const MaxMonJobs = 8

// MonTarget is the target of a monitor group.
type MonTarget struct {
	TargetID int64    `json:"target_id"`
	Protocol string   `json:"protocol"`
	Host     string   `json:"host"`              // SNI, SSH or MX host name, DNSSEC zone, or identity-provider host
	Port     int      `json:"port,omitempty"`    // not for dnssec
	Addr     string   `json:"addr,omitempty"`    // resolved at dispatch; not for dnssec or oidc
	CDN      bool     `json:"cdn,omitempty"`     // the address is a CDN's
	Domains  []string `json:"domains,omitempty"` // oidc: where the key set may live
	Jobs     []MonJob `json:"jobs"`
}

// MonJob is one planned job (pqr.mon_job).
type MonJob struct {
	ID      int64  `json:"id"`
	Probe   string `json:"probe"`
	Arg     string `json:"arg,omitempty"` // P2: the group; P6: drop,draft,tls12; P1a: "record" (a dispute's re-measurement)
	Reprobe bool   `json:"reprobe,omitempty"`
}

// MonObs is one job's observation.
type MonObs struct {
	JobID     int64     `json:"job_id"`
	TargetID  int64     `json:"target_id"`
	Probe     string    `json:"probe"`
	Arg       string    `json:"arg,omitempty"`
	StartedAt time.Time `json:"started_at"`
	Outcome   string    `json:"outcome"` // ok, or what went wrong
	Error     string    `json:"error,omitempty"`

	TLS    *Observation              `json:"tls,omitempty"` // P1a, P1b, P1c; MX after STARTTLS
	Codec  []codecprobe.Observation  `json:"codec,omitempty"`
	P2     []codecprobe.GroupSupport `json:"p2,omitempty"`
	SSH    *sshprobe.Result          `json:"ssh,omitempty"`
	Mail   *MailInfo                 `json:"mail,omitempty"`
	DNSKEY *dnskey.Result            `json:"dnskey,omitempty"`
	OIDC   *oidcprobe.Result         `json:"oidc,omitempty"`
}

// MailInfo is what the SMTP conversation showed before TLS.
type MailInfo struct {
	Greeting string   `json:"greeting"`
	EHLO     []string `json:"ehlo,omitempty"`
	StartTLS bool     `json:"starttls"`
}

// Outcomes of the non-TLS probes, beside tlsprobe's.
const (
	OutcomeOK          = "ok"
	OutcomeRefusedByUs = "guard_refused" // the deny list or address guard
	OutcomeNoStartTLS  = "no_starttls"
	OutcomeInjection   = "injection" // bytes after STARTTLS's 220, before the handshake
	OutcomeProtocol    = "protocol_error"
	OutcomeUnreachable = "unreachable"
	OutcomeNoDiscovery = "no_discovery" // no OpenID Connect discovery document
)

var monProbes = map[string][]string{
	ProtoTLS:    {"P1a", "P1b", "P1c", codecprobe.JobP4, codecprobe.JobP2, "P6"},
	ProtoSSH:    {ProbeSSH},
	ProtoSMTP:   {ProbeMX},
	ProtoDNSSEC: {ProbeDNSKEY},
	ProtoOIDC:   {ProbeOIDC},
}

// MonitorProbeKnown reports whether a protocol's targets run a probe.
func MonitorProbeKnown(protocol, probe string) bool {
	for _, p := range monProbes[protocol] {
		if p == probe {
			return true
		}
	}
	return false
}

func (g Group) validateMonitor() error {
	if g.V != Version3 {
		return errors.New("probemsg: a monitor group must be version 3")
	}
	m := g.Mon
	if m == nil || m.TargetID <= 0 || len(m.Jobs) == 0 || len(m.Jobs) > MaxMonJobs {
		return errors.New("probemsg: monitor group without a target or jobs")
	}
	if !hostRE.MatchString(m.Host) || len(m.Host) > 253 {
		return fmt.Errorf("probemsg: host %q", m.Host)
	}
	switch m.Protocol {
	case ProtoTLS, ProtoSSH:
		if m.Port < 1 || m.Port > 65535 {
			return fmt.Errorf("probemsg: port %d", m.Port)
		}
	case ProtoSMTP:
		if m.Port != 25 {
			return fmt.Errorf("probemsg: mail on port %d", m.Port)
		}
	case ProtoOIDC:
		if m.Port != 443 {
			return fmt.Errorf("probemsg: identity provider on port %d", m.Port)
		}
	case ProtoDNSSEC:
		if m.Port != 0 || m.Addr != "" {
			return errors.New("probemsg: a DNSSEC target has no address")
		}
	default:
		return fmt.Errorf("probemsg: protocol %q", m.Protocol)
	}
	if m.Protocol == ProtoTLS || m.Protocol == ProtoSSH || m.Protocol == ProtoSMTP {
		a, err := netip.ParseAddr(m.Addr)
		if err != nil || !a.Is4() {
			return fmt.Errorf("probemsg: address %q", m.Addr)
		}
	}
	for _, d := range m.Domains {
		if !hostRE.MatchString(d) {
			return fmt.Errorf("probemsg: domain %q", d)
		}
	}
	for _, j := range m.Jobs {
		if j.ID <= 0 || !MonitorProbeKnown(m.Protocol, j.Probe) {
			return fmt.Errorf("probemsg: job %d probe %q for %s", j.ID, j.Probe, m.Protocol)
		}
		if j.Probe == codecprobe.JobP2 {
			if _, ok := codecprobe.GroupByName(j.Arg); !ok {
				return fmt.Errorf("probemsg: P2 group %q", j.Arg)
			}
		}
		if j.Arg == ArgRecord && j.Probe != "P1a" {
			return fmt.Errorf("probemsg: only P1a records its handshake, not %q", j.Probe)
		}
	}
	return nil
}

// MonitorResultKey is where a monitor group's result goes. S3 raises events
// for results/monitor/ as for results/groups/, onto the same queue.
func MonitorResultKey(region string, day time.Time, groupID int64, attempt int) string {
	return fmt.Sprintf("results/monitor/%s/%s/%d-%d.json", region, day.UTC().Format("2006-01-02"), groupID, attempt)
}

var monitorKeyRE = regexp.MustCompile(`^results/monitor/([a-z0-9-]+)/(\d{4}-\d{2}-\d{2})/([0-9]+)-([0-9]+)\.json$`)

// ParseMonitorResultKey splits a monitor result key.
func ParseMonitorResultKey(key string) (region string, groupID int64, attempt int, err error) {
	m := monitorKeyRE.FindStringSubmatch(key)
	if m == nil {
		return "", 0, 0, fmt.Errorf("probemsg: monitor result key %q", key)
	}
	_, err = fmt.Sscan(m[3], &groupID)
	if err == nil {
		_, err = fmt.Sscan(m[4], &attempt)
	}
	return m[1], groupID, attempt, err
}
