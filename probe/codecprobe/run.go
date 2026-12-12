package codecprobe

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

// Outcomes of one hello. Connect failures use tlsprobe's names.
const (
	Answer        = "answer"         // a ServerHello, HelloRetryRequest or alert that Check accepts
	Lost          = "lost"           // a timeout, a reset, or a close without an answer
	ProtocolError = "protocol_error" // the server answered, but broke the protocol; recorded, never interpreted
)

// Reasons a hello was lost.
const (
	LostTimeout = "timeout"
	LostReset   = "reset"
	LostClosed  = "closed"
)

// Kinds of answer.
const (
	KindServerHello = "server_hello"
	KindRetry       = "hello_retry_request"
	KindAlert       = "alert"
)

// Offer is what a hello contained, stored with its answer.
type Offer struct {
	Versions []uint16 `json:"versions"`
	Groups   []uint16 `json:"groups"`
	Shares   []uint16 `json:"shares"`
	PadTo    int      `json:"pad_to,omitempty"`
}

// Observation is one hello and the server's first answer.
type Observation struct {
	Probe      string    `json:"probe"`
	Addr       string    `json:"addr"`
	SNI        string    `json:"sni"`
	StartedAt  time.Time `json:"started_at"`
	Offer      Offer     `json:"offer"`
	HelloBytes int       `json:"hello_bytes"`
	Outcome    string    `json:"outcome"`
	Lost       string    `json:"lost,omitempty"`
	Kind       string    `json:"kind,omitempty"`
	Version    uint16    `json:"tls_version,omitempty"`
	Suite      uint16    `json:"suite,omitempty"`
	Group      uint16    `json:"group,omitempty"`
	ShareLen   int       `json:"share_len,omitempty"`
	Alert      int       `json:"alert,omitempty"` // alert description, when Kind is alert
	Downgrade  bool      `json:"downgrade,omitempty"`
	ConnectMS  int64     `json:"connect_ms"`
	AnswerMS   int64     `json:"answer_ms"`
	Error      string    `json:"error,omitempty"`
}

// Answered reports whether the server answered at all: an alert or a protocol
// error is an answer; a loss or a failed connect is not.
func (o Observation) Answered() bool { return o.Outcome == Answer || o.Outcome == ProtocolError }

// Default timeouts, as for P1.
const (
	DefaultConnectTimeout = tlsprobe.DefaultConnectTimeout
	DefaultAnswerTimeout  = tlsprobe.DefaultHandshakeTimeout
)

// Runner sends hellos. Dial is the guarded dialer; the caller holds the rate
// limiter's grant for each connection.
type Runner struct {
	Dial           tlsprobe.DialFunc
	ConnectTimeout time.Duration
	AnswerTimeout  time.Duration
	Now            func() time.Time
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Run sends the named hello to t and reads the first answer.
func (r *Runner) Run(ctx context.Context, name string, t tlsprobe.Target) Observation {
	s, err := Spec(name, t.SNI)
	if err != nil {
		return Observation{Probe: name, Addr: t.Addr.String(), SNI: t.SNI, StartedAt: r.now().UTC(), Outcome: ProtocolError, Error: err.Error()}
	}
	return r.RunSpec(ctx, name, s, t)
}

// RunSpec sends any hello.
func (r *Runner) RunSpec(ctx context.Context, name string, s hello.Spec, t tlsprobe.Target) Observation {
	o := Observation{Probe: name, Addr: t.Addr.String(), SNI: t.SNI, StartedAt: r.now().UTC(), Offer: offerOf(s)}
	h, err := hello.Build(s)
	if err != nil {
		o.Outcome, o.Error = ProtocolError, err.Error()
		return o
	}
	o.HelloBytes = len(h.Record)
	ct, at := r.ConnectTimeout, r.AnswerTimeout
	if ct == 0 {
		ct = DefaultConnectTimeout
	}
	if at == 0 {
		at = DefaultAnswerTimeout
	}
	port := t.Port
	if port == 0 {
		port = 443
	}
	dctx, cancel := context.WithTimeout(ctx, ct)
	start := time.Now()
	conn, err := r.Dial(dctx, "tcp", net.JoinHostPort(t.Addr.String(), strconv.Itoa(int(port))))
	cancel()
	o.ConnectMS = time.Since(start).Milliseconds()
	if err != nil {
		o.Outcome, o.Error = tlsprobe.DialOutcome(err), err.Error()
		return o
	}
	defer conn.Close()
	deadline := time.Now().Add(at)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	sent := time.Now()
	if _, err := conn.Write(h.Record); err != nil {
		o.Outcome, o.Lost, o.Error = Lost, lostReason(err), err.Error()
		return o
	}
	cr := &countingReader{r: conn}
	f, err := hello.Read(cr)
	o.AnswerMS = time.Since(sent).Milliseconds()
	switch {
	case err == nil:
		if cerr := hello.Check(f, s); cerr != nil {
			o.Outcome, o.Error = ProtocolError, cerr.Error()
		} else {
			o.Outcome = Answer
		}
		fill(&o, f)
	case errors.Is(err, hello.ErrProtocol):
		o.Outcome, o.Error = ProtocolError, err.Error()
	case cr.n > 0 && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)):
		o.Outcome, o.Error = ProtocolError, "answer cut short: "+err.Error() // something came back, then the connection closed
	default:
		o.Outcome, o.Lost, o.Error = Lost, lostReason(err), err.Error()
	}
	return o
}

func fill(o *Observation, f *hello.Flight) {
	switch f.Kind {
	case hello.KindServerHello:
		o.Kind = KindServerHello
	case hello.KindHelloRetryRequest:
		o.Kind = KindRetry
	case hello.KindAlert:
		o.Kind, o.Alert = KindAlert, int(f.AlertDesc)
		return
	}
	o.Version, o.Suite, o.Group, o.ShareLen, o.Downgrade = f.Version, f.Suite, uint16(f.Group), len(f.ServerShare), f.Downgrade
}

func lostReason(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return LostTimeout
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return LostReset
	}
	return LostClosed
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func offerOf(s hello.Spec) Offer {
	o := Offer{Versions: append([]uint16(nil), s.Versions...), PadTo: s.PadTo, Groups: []uint16{}, Shares: []uint16{}}
	for _, g := range s.Groups {
		o.Groups = append(o.Groups, uint16(g))
	}
	for _, g := range s.Shares {
		o.Shares = append(o.Shares, uint16(g))
	}
	return o
}

// Target builds a probe target.
func Target(addr netip.Addr, port uint16, sni string) tlsprobe.Target {
	return tlsprobe.Target{Addr: addr, Port: port, SNI: sni}
}
