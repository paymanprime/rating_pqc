// Package tlsprobe runs one pinned probe configuration against one address
// and name, and records what the plan's observation table asks for: outcome,
// version, cipher, negotiated group (cross-checked against the ServerHello in
// the transcript), HelloRetryRequest, ALPN, the certificates as sent, SCTs,
// timings, and the first 16 KB in each direction.
//
// The probe completes the handshake and closes the connection. It sends no
// application data and never judges the certificates; the classifier does.
package tlsprobe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"syscall"
	"time"

	"github.com/paymanprime/rating_pqc/probe/denylist"
	"github.com/paymanprime/rating_pqc/probe/guard"
	"github.com/paymanprime/rating_pqc/probe/record"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
)

// Outcomes, as in the plan's observation table.
const (
	OK               = "ok"
	DNSFailed        = "dns_failed"
	GuardRefused     = "guard_refused"
	Denylisted       = "denylisted"
	ConnectTimeout   = "connect_timeout"
	Refused          = "refused"
	Reset            = "reset"
	HandshakeTimeout = "handshake_timeout"
	ProtocolError    = "protocol_error"
	alertPrefix      = "tls_alert:"
)

// Retryable reports whether an outcome is retried once from the other
// region: a timeout, a reset or a refusal. A TLS alert is the server's
// deliberate answer and is not retried.
func Retryable(outcome string) bool {
	switch outcome {
	case ConnectTimeout, HandshakeTimeout, Refused, Reset:
		return true
	}
	return false
}

// Default timeouts.
const (
	DefaultConnectTimeout   = 5 * time.Second
	DefaultHandshakeTimeout = 10 * time.Second
)

// Target is one address and the name sent as SNI.
type Target struct {
	Addr netip.Addr
	Port uint16
	SNI  string
}

// Result is one probe's observation.
type Result struct {
	Probe       string    `json:"probe"`
	Addr        string    `json:"addr"`
	SNI         string    `json:"sni"`
	StartedAt   time.Time `json:"started_at"`
	Outcome     string    `json:"outcome"`
	Version     uint16    `json:"tls_version,omitempty"`
	Cipher      uint16    `json:"cipher,omitempty"`
	CurveID     uint16    `json:"curve_id,omitempty"`
	HRR         bool      `json:"hrr,omitempty"`
	ALPN        string    `json:"alpn,omitempty"`
	Chain       [][]byte  `json:"-"`
	SCTs        [][]byte  `json:"scts,omitempty"`
	ConnectMS   int64     `json:"connect_ms"`
	HandshakeMS int64     `json:"handshake_ms"`
	Flight      Flight    `json:"flight"`
	// Mismatch is set when the library and the transcript disagree about the
	// group or the HelloRetryRequest; the transcript's value is recorded.
	Mismatch string `json:"mismatch,omitempty"`
	Error    string `json:"error,omitempty"`
	In       []byte `json:"-"` // transcript, server to client
	Out      []byte `json:"-"` // transcript, client to server
}

// DialFunc opens a TCP connection.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// GuardedDial returns a dialer whose Control function checks the address the
// kernel is about to connect to: the second of the guard's two checks, which
// defeats DNS rebinding. check is usually a deny-list guard's CheckAddr.
func GuardedDial(check func(netip.Addr) error, timeout time.Duration) DialFunc {
	d := &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: %v", guard.ErrRefused, err)
			}
			a, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("%w: %v", guard.ErrRefused, err)
			}
			return check(a)
		},
	}
	return d.DialContext
}

// Prober runs probes.
type Prober struct {
	Dial             DialFunc
	ConnectTimeout   time.Duration
	HandshakeTimeout time.Duration
	Now              func() time.Time
}

func (p *Prober) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Capture is a handshake kept for a record (Stage 2 plan, "Recorded
// handshakes"): the bytes each way and the two handshake traffic secrets.
type Capture struct {
	ToServer, ToClient []byte
	KeyLog             string
}

// Run performs one handshake with one probe configuration.
func (p *Prober) Run(ctx context.Context, probe tlsconfig.Probe, t Target) Result {
	r, _ := p.run(ctx, probe, t, false)
	return r
}

// RunRecorded is Run, also keeping the handshake. The capture is nil unless
// a TLS 1.3 handshake completed: the checker verifies TLS 1.3 only. The
// ClientHello is the same as Run's; only a key-log writer is added.
func (p *Prober) RunRecorded(ctx context.Context, probe tlsconfig.Probe, t Target) (Result, *Capture) {
	return p.run(ctx, probe, t, true)
}

func (p *Prober) run(ctx context.Context, probe tlsconfig.Probe, t Target, keep bool) (Result, *Capture) {
	r := Result{Probe: probe.Name, Addr: t.Addr.String(), SNI: t.SNI, StartedAt: p.now().UTC(), Flight: Flight{Alert: -1}}
	ct, ht := p.ConnectTimeout, p.HandshakeTimeout
	if ct == 0 {
		ct = DefaultConnectTimeout
	}
	if ht == 0 {
		ht = DefaultHandshakeTimeout
	}
	port := t.Port
	if port == 0 {
		port = 443
	}
	dctx, cancel := context.WithTimeout(ctx, ct)
	start := time.Now()
	raw, err := p.Dial(dctx, "tcp", net.JoinHostPort(t.Addr.String(), strconv.Itoa(int(port))))
	cancel()
	r.ConnectMS = time.Since(start).Milliseconds()
	if err != nil {
		r.Outcome, r.Error = dialOutcome(err), err.Error()
		return r, nil
	}
	var tee *record.Tee
	var kl *record.KeyLog
	cfg := probe.ClientConfig(t.SNI)
	if keep {
		tee, kl = &record.Tee{Conn: raw}, &record.KeyLog{}
		raw, cfg.KeyLogWriter = tee, kl
	}
	rec := &recorder{Conn: raw}
	defer rec.Close()
	conn := tls.Client(rec, cfg)
	hctx, hcancel := context.WithTimeout(ctx, ht)
	defer hcancel()
	_ = rec.SetDeadline(time.Now().Add(ht))
	hs := time.Now()
	err = conn.HandshakeContext(hctx)
	r.HandshakeMS = time.Since(hs).Milliseconds()
	r.In, r.Out = rec.transcript()
	if f, ferr := ParseServerFlight(r.In); ferr == nil {
		r.Flight = f
	}
	if err != nil {
		r.Outcome, r.Error = handshakeOutcome(err, r.Flight), err.Error()
		return r, nil
	}
	st := conn.ConnectionState()
	r.Outcome = OK
	r.Version, r.Cipher, r.ALPN = st.Version, st.CipherSuite, st.NegotiatedProtocol
	for _, c := range st.PeerCertificates {
		r.Chain = append(r.Chain, c.Raw)
	}
	r.SCTs = st.SignedCertificateTimestamps
	r.CurveID, r.HRR = r.Flight.Group, r.Flight.HRR
	if g, ok := tlsconfig.NegotiatedGroup(st); ok {
		if r.Flight.Group == 0 {
			r.CurveID = uint16(g)
		} else if uint16(g) != r.Flight.Group {
			r.Mismatch = fmt.Sprintf("group: library %s, transcript %s", tlsconfig.GroupName(uint16(g)), tlsconfig.GroupName(r.Flight.Group))
		}
	}
	if h, ok := tlsconfig.SawHelloRetryRequest(st); ok && h != r.Flight.HRR && r.Flight.Version != 0 {
		r.Mismatch += fmt.Sprintf(" hrr: library %v, transcript %v", h, r.Flight.HRR)
	}
	_ = conn.Close() // close_notify; no application data
	if !keep || st.Version != tls.VersionTLS13 {
		return r, nil
	}
	ts, tc := tee.Bytes()
	return r, &Capture{ToServer: ts, ToClient: tc, KeyLog: kl.String()}
}

// DialOutcome names the outcome of a failed connect, as Run records it.
func DialOutcome(err error) string { return dialOutcome(err) }

func dialOutcome(err error) string {
	switch {
	case errors.Is(err, denylist.ErrOptedOut):
		return Denylisted
	case errors.Is(err, guard.ErrRefused), errors.Is(err, denylist.ErrNoCurrentList):
		return GuardRefused
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return Refused
	case errors.Is(err, syscall.ECONNRESET):
		return Reset
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return ConnectTimeout
	}
	return Refused
}

func handshakeOutcome(err error, f Flight) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" {
		if v := reflect.ValueOf(op.Err); v.Kind() == reflect.Uint8 {
			return alertPrefix + strconv.FormatUint(v.Uint(), 10)
		}
	}
	if f.Alert >= 0 {
		return alertPrefix + strconv.Itoa(f.Alert)
	}
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return HandshakeTimeout
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return Reset
	}
	return ProtocolError
}
