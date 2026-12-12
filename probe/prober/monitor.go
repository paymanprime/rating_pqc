package prober

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/denylist"
	"github.com/paymanprime/rating_pqc/probe/dnskey"
	"github.com/paymanprime/rating_pqc/probe/idpfind"
	"github.com/paymanprime/rating_pqc/probe/mailprobe"
	"github.com/paymanprime/rating_pqc/probe/mtc"
	"github.com/paymanprime/rating_pqc/probe/oidcprobe"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/probe/record"
	"github.com/paymanprime/rating_pqc/probe/samlmeta"
	"github.com/paymanprime/rating_pqc/probe/sshprobe"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

// Monitor holds the Stage 3 probes' settings. A zero value runs them with
// the defaults below; Resolver must be set for DNSKEY.
type Monitor struct {
	Resolver   string        // a validating resolver, host:53, in this region (the VPC's, with DNSSEC validation on)
	Helo       string        // EHLO name; default mailprobe.Helo
	SSHVersion string        // SSH version string; default sshprobe.ClientVersion
	Timeout    time.Duration // per SSH, mail, DNS or HTTP exchange; default 15 s
	// MTC is the Merkle Tree Certificate detector's configuration (Stage 5,
	// PQR_MTC): the trust_anchors code point and the MTC CAs. Unset, MTC
	// jobs report "not_configured".
	MTC mtc.Config

	// For tests: Dial replaces the guarded dialer for SSH, mail and the
	// identity provider's HTTPS; RootCAs replaces the system's roots there.
	Dial    tlsprobe.DialFunc
	RootCAs *x509.CertPool
}

func (m Monitor) timeout() time.Duration {
	if m.Timeout > 0 {
		return m.Timeout
	}
	return 15 * time.Second
}

// runMonitor runs one target's due jobs, in order. The guard checks the
// name, then the address, then (in the dialer) the address the kernel is
// about to connect to; every connection to the supplier takes the limiter's
// grant for its address, name and CDN, as the free check's do.
func (p *Prober) runMonitor(ctx context.Context, g probemsg.Group, r *probemsg.Result) error {
	m := g.Mon
	now := p.now
	refuse := func(err error) error {
		out := probemsg.OutcomeRefusedByUs
		if errors.Is(err, denylist.ErrOptedOut) {
			out = tlsprobe.Denylisted
		}
		for _, j := range m.Jobs {
			r.Monitor = append(r.Monitor, probemsg.MonObs{JobID: j.ID, TargetID: m.TargetID, Probe: j.Probe, Arg: j.Arg,
				StartedAt: now().UTC(), Outcome: out, Error: err.Error()})
		}
		return nil
	}
	if err := p.Guard.CheckName(m.Host, now()); err != nil {
		if errors.Is(err, denylist.ErrNoCurrentList) {
			return fmt.Errorf("%w: %v", errAbandon, err)
		}
		return refuse(err)
	}
	var addr netip.Addr
	var ap netip.AddrPort
	if m.Addr != "" {
		addr = netip.MustParseAddr(m.Addr)
		ap = netip.AddrPortFrom(addr, uint16(m.Port))
		if err := p.Guard.CheckAddr(addr, now()); err != nil {
			if errors.Is(err, denylist.ErrNoCurrentList) {
				return fmt.Errorf("%w: %v", errAbandon, err)
			}
			return refuse(err)
		}
	}
	check := func(a netip.Addr) error { return p.Guard.CheckAddr(a, now()) }
	dial := tlsprobe.GuardedDial(check, tlsprobe.DefaultConnectTimeout)
	if p.Monitor.Dial != nil {
		dial = p.Monitor.Dial
	}
	tp := p.TLS
	if tp == nil {
		tp = &tlsprobe.Prober{Dial: dial}
	}
	cr := p.Codec
	if cr == nil {
		cr = &codecprobe.Runner{Dial: dial}
	}
	acquire := func(ctx context.Context) (func(), error) {
		return p.Limiter.Acquire(ctx, ap, m.Host, m.CDN)
	}
	target := tlsprobe.Target{Addr: addr, Port: uint16(m.Port), SNI: m.Host}
	tlsObs := func(res tlsprobe.Result) *probemsg.Observation {
		o := &probemsg.Observation{EndpointID: m.TargetID, Result: res}
		for _, der := range res.Chain {
			h := sha256.Sum256(der)
			k := hex.EncodeToString(h[:])
			o.Chain = append(o.Chain, k)
			r.Certs[k] = der
		}
		return o
	}
	for _, j := range m.Jobs {
		if ctx.Err() != nil {
			break
		}
		o := probemsg.MonObs{JobID: j.ID, TargetID: m.TargetID, Probe: j.Probe, Arg: j.Arg, StartedAt: now().UTC(), Outcome: probemsg.OutcomeOK}
		fail := func(outcome string, err error) {
			o.Outcome = outcome
			if err != nil {
				o.Error = err.Error()
			}
		}
		switch j.Probe {
		case "P1a", "P1b", "P1c":
			release, err := acquire(ctx)
			if err != nil {
				fail(tlsprobe.ConnectTimeout, err)
				break
			}
			var res tlsprobe.Result
			var capture *tlsprobe.Capture
			if j.Arg == probemsg.ArgRecord && j.Probe == "P1a" {
				res, capture = tp.RunRecorded(ctx, probeByName(j.Probe), target)
			} else {
				res = tp.Run(ctx, probeByName(j.Probe), target)
			}
			release()
			o.TLS, o.Outcome = tlsObs(res), res.Outcome
			if capture != nil {
				rec := &record.Record{
					Target:   record.Target{Host: m.Host, Addr: m.Addr, Port: m.Port, Region: p.Region, ProberVersion: Version, ObservedAt: res.StartedAt},
					Claim:    record.Claim{Group: res.CurveID, Version: res.Version, Chain: record.ChainFingerprint(res.Chain)},
					ToServer: capture.ToServer, ToClient: capture.ToClient, KeyLog: capture.KeyLog,
				}
				if b, digest, err := rec.Encode(); err != nil {
					p.log().Warn("record not encoded", "err", err)
				} else if err := p.Store.PutRecord(ctx, record.Key(record.KindR1, digest), b); err != nil {
					p.log().Warn("record not stored", "err", err)
				} else {
					o.TLS.RecordDigest = digest
				}
			}
		case codecprobe.JobP4, "P6":
			jobs := []string{j.Probe}
			if j.Probe == "P6" {
				jobs = []string{codecprobe.JobDrop, codecprobe.JobDraft, codecprobe.JobT12}
			}
			for _, h := range codecprobe.Hellos(jobs) {
				release, err := acquire(ctx)
				if err != nil {
					break
				}
				o.Codec = append(o.Codec, cr.Run(ctx, h, target))
				release()
			}
			if len(o.Codec) == 0 {
				fail(tlsprobe.ConnectTimeout, errors.New("no hello sent"))
			}
		case codecprobe.JobP2:
			grp, _ := codecprobe.GroupByName(j.Arg) // validated
			obs, sup, ok := cr.RunP2Group(ctx, target, grp, acquire)
			o.Codec = obs
			if ok {
				o.P2 = []codecprobe.GroupSupport{sup}
			} else {
				fail(tlsprobe.ConnectTimeout, errors.New("no hello sent"))
			}
		case probemsg.ProbeSSH:
			res, outcome, err := p.monitorSSH(ctx, dial, ap, acquire)
			o.SSH = res
			if err != nil {
				fail(outcome, err)
			}
		case probemsg.ProbeMX:
			info, res, outcome, err := p.monitorMail(ctx, dial, ap, target, acquire)
			o.Mail = info
			if res != nil {
				o.TLS = tlsObs(*res)
				outcome = res.Outcome
			}
			if err != nil || outcome != probemsg.OutcomeOK {
				fail(outcome, err)
			}
		case probemsg.ProbeDNSKEY:
			if p.Monitor.Resolver == "" {
				fail(probemsg.OutcomeUnreachable, errors.New("no validating resolver configured"))
				break
			}
			res, err := dnskey.Lookup(p.Monitor.Resolver, m.Host, p.Monitor.timeout())
			o.DNSKEY = res
			if err != nil {
				fail(probemsg.OutcomeProtocol, err)
			}
		case probemsg.ProbeOIDC:
			res, err := oidcprobe.Probe(ctx, p.oidcClient(dial), m.URL(), m.Domains)
			o.OIDC = res
			if err != nil {
				out := probemsg.OutcomeProtocol
				if strings.Contains(err.Error(), "404") || strings.Contains(err.Error(), "discovery") {
					out = probemsg.OutcomeNoDiscovery
				}
				fail(out, err)
				// Stage 5: a sign-in host that is not itself a provider may
				// lead to one. Read its sign-in page once (the host's root).
				if out == probemsg.OutcomeNoDiscovery && m.Path == "" {
					if found, ferr := idpfind.Find(ctx, p.oidcClient(dial), "https://"+m.Host+"/"); len(found.Candidates) > 0 || ferr == nil {
						o.IDP = found
					}
				}
			}
		case probemsg.ProbeSAML:
			res, err := samlmeta.Fetch(ctx, p.oidcClient(dial), m.URL(), m.Domains, m.Entity)
			o.SAML = res
			if err != nil {
				fail(probemsg.OutcomeProtocol, err)
			}
		case probemsg.ProbeMTC:
			if !p.Monitor.MTC.Configured() {
				fail(probemsg.OutcomeNotSet, errors.New("no trust_anchors code point or MTC CAs configured on this probe host"))
				break
			}
			// Each of the (at most two) handshakes holds the limiter's grant
			// until its connection closes.
			conn := func(ctx context.Context) (net.Conn, error) {
				release, err := acquire(ctx)
				if err != nil {
					return nil, err
				}
				c, err := dial(ctx, "tcp", ap.String())
				if err != nil {
					release()
					return nil, err
				}
				return &releasingConn{Conn: c, release: release}, nil
			}
			res, err := mtc.Detect(p.Monitor.MTC, mtc.ConnDialer(ctx, conn, m.Host, p.Monitor.MTC, p.Monitor.timeout()))
			o.MTC = res
			if err != nil {
				out := probemsg.OutcomeProtocol
				var ne net.Error
				if errors.As(err, &ne) {
					out = connOutcome(err)
				}
				fail(out, err)
			}
		}
		r.Monitor = append(r.Monitor, o)
	}
	return nil
}

// monitorSSH reads the server's offer and the host key a current client
// would be given. It never authenticates.
func (p *Prober) monitorSSH(ctx context.Context, dial tlsprobe.DialFunc, ap netip.AddrPort, acquire codecprobe.Acquire) (*sshprobe.Result, string, error) {
	release, err := acquire(ctx)
	if err != nil {
		return nil, tlsprobe.ConnectTimeout, err
	}
	defer release()
	c, err := dial(ctx, "tcp", ap.String())
	if err != nil {
		return nil, connOutcome(err), err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(p.Monitor.timeout()))
	v := p.Monitor.SSHVersion
	if v == "" {
		v = sshprobe.ClientVersion
	}
	res, err := sshprobe.ExchangeAs(c, v)
	if err != nil {
		if errors.Is(err, sshprobe.ErrProtocol) {
			return res, probemsg.OutcomeProtocol, err
		}
		return res, connOutcome(err), err
	}
	return res, probemsg.OutcomeOK, nil
}

// monitorMail runs the SMTP conversation up to STARTTLS's 220 and then
// P1a's handshake over the same connection. It never sends MAIL FROM.
func (p *Prober) monitorMail(ctx context.Context, dial tlsprobe.DialFunc, ap netip.AddrPort, t tlsprobe.Target, acquire codecprobe.Acquire) (*probemsg.MailInfo, *tlsprobe.Result, string, error) {
	release, err := acquire(ctx)
	if err != nil {
		return nil, nil, tlsprobe.ConnectTimeout, err
	}
	defer release()
	c, err := dial(ctx, "tcp", ap.String())
	if err != nil {
		return nil, nil, connOutcome(err), err
	}
	_ = c.SetDeadline(time.Now().Add(p.Monitor.timeout()))
	helo := p.Monitor.Helo
	if helo == "" {
		helo = mailprobe.Helo
	}
	s, err := mailprobe.Handshake(c, helo)
	if err != nil {
		c.Close()
		switch {
		case errors.Is(err, mailprobe.ErrNoStartTLS):
			return &probemsg.MailInfo{}, nil, probemsg.OutcomeNoStartTLS, err
		case errors.Is(err, mailprobe.ErrInjection):
			return &probemsg.MailInfo{StartTLS: true}, nil, probemsg.OutcomeInjection, err
		}
		return nil, nil, connOutcome(err), err
	}
	info := &probemsg.MailInfo{Greeting: truncate(s.Greeting, 512), EHLO: s.EHLO, StartTLS: true}
	_ = s.Conn.SetDeadline(time.Time{})
	used := false
	over := &tlsprobe.Prober{Dial: func(context.Context, string, string) (net.Conn, error) {
		if used {
			return nil, errors.New("the STARTTLS connection is used once")
		}
		used = true
		return s.Conn, nil
	}}
	res := over.Run(ctx, tlsconfig.P1a, t)
	return info, &res, res.Outcome, nil
}

// oidcClient fetches the discovery document and key set through the guard:
// every connection's address is checked as it is made, and a redirect is
// never followed.
func (p *Prober) oidcClient(dial tlsprobe.DialFunc) *http.Client {
	return &http.Client{
		Timeout: p.Monitor.timeout(),
		Transport: guardedNames{p, &http.Transport{
			DialContext:            dial,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: p.Monitor.RootCAs},
			ForceAttemptHTTP2:      false,
			MaxResponseHeaderBytes: 32 << 10,
			DisableKeepAlives:      true,
			TLSHandshakeTimeout:    p.Monitor.timeout(),
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// guardedNames checks each request's host name against the deny list before
// the transport connects: the key set may be on another host of the
// supplier's, which may have opted out on its own.
type guardedNames struct {
	p    *Prober
	next http.RoundTripper
}

func (g guardedNames) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := g.p.Guard.CheckName(r.URL.Hostname(), g.p.now()); err != nil {
		return nil, err
	}
	return g.next.RoundTrip(r)
}

func connOutcome(err error) string {
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return tlsprobe.ConnectTimeout
	case strings.Contains(err.Error(), "refused"):
		return tlsprobe.Refused
	}
	return probemsg.OutcomeUnreachable
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// releasingConn gives back a limiter grant when the connection closes.
type releasingConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *releasingConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
