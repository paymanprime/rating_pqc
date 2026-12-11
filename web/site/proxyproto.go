package site

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// The Network Load Balancer passes TCP through and prepends a PROXY protocol
// version 2 header, so the service sees the client's address for quotas and
// rate limits while terminating TLS itself.

var ppSignature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// ErrNoProxyHeader is returned for a connection without a valid header when
// one is required.
var ErrNoProxyHeader = errors.New("proxy protocol: no valid v2 header")

// ProxyListener wraps a listener whose connections start with a PROXY v2
// header. Accept returns connections whose RemoteAddr is the client's.
type ProxyListener struct {
	net.Listener
	// Required refuses connections without a header (production: only the
	// load balancer can reach the tasks).
	Required bool
	Timeout  time.Duration // for reading the header; default 5 s
}

// Accept implements net.Listener. The header is read lazily, in the
// connection's own goroutine, so a slow client cannot stall the accept loop.
func (l *ProxyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &proxyConn{Conn: c, l: l}, nil
}

type proxyConn struct {
	net.Conn
	l      *ProxyListener
	once   sync.Once
	r      *bufio.Reader
	remote net.Addr
	err    error
}

func (c *proxyConn) init() {
	c.once.Do(func() {
		t := c.l.Timeout
		if t == 0 {
			t = 5 * time.Second
		}
		_ = c.Conn.SetReadDeadline(time.Now().Add(t))
		defer func() { _ = c.Conn.SetReadDeadline(time.Time{}) }()
		c.r = bufio.NewReader(c.Conn)
		c.remote = c.Conn.RemoteAddr()
		peek, err := c.r.Peek(len(ppSignature))
		if err != nil || !bytes.Equal(peek, ppSignature) {
			if c.l.Required {
				c.err = ErrNoProxyHeader
			}
			return
		}
		remote, err := ReadProxyHeader(c.r)
		if err != nil {
			c.err = err
			return
		}
		if remote != nil { // nil: LOCAL, the balancer's own health check
			c.remote = remote
		}
	})
}

func (c *proxyConn) Read(b []byte) (int, error) {
	c.init()
	if c.err != nil {
		_ = c.Conn.Close()
		return 0, c.err
	}
	return c.r.Read(b)
}

func (c *proxyConn) RemoteAddr() net.Addr {
	c.init()
	return c.remote
}

// ReadProxyHeader reads one PROXY v2 header and returns the source address,
// or nil for a LOCAL command.
func ReadProxyHeader(r io.Reader) (net.Addr, error) {
	hdr := make([]byte, 16)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[:12], ppSignature) || hdr[12]>>4 != 2 {
		return nil, ErrNoProxyHeader
	}
	cmd, fam := hdr[12]&0x0F, hdr[13]
	n := int(binary.BigEndian.Uint16(hdr[14:16]))
	if n > 1024 {
		return nil, fmt.Errorf("%w: header of %d bytes", ErrNoProxyHeader, n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	switch cmd {
	case 0:
		return nil, nil
	case 1:
	default:
		return nil, fmt.Errorf("%w: command %d", ErrNoProxyHeader, cmd)
	}
	switch fam {
	case 0x11: // TCP over IPv4
		if n < 12 {
			return nil, ErrNoProxyHeader
		}
		a := netip.AddrFrom4([4]byte(body[0:4]))
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(a, binary.BigEndian.Uint16(body[8:10]))), nil
	case 0x21: // TCP over IPv6
		if n < 36 {
			return nil, ErrNoProxyHeader
		}
		a := netip.AddrFrom16([16]byte(body[0:16]))
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(a, binary.BigEndian.Uint16(body[32:34]))), nil
	}
	return nil, fmt.Errorf("%w: family %#x", ErrNoProxyHeader, fam)
}

// ProxyHeader encodes a PROXY v2 header for a TCP source and destination; the
// tests and the local development proxy use it.
func ProxyHeader(src, dst netip.AddrPort) []byte {
	b := append([]byte{}, ppSignature...)
	if src.Addr().Is4() {
		b = append(b, 0x21, 0x11, 0, 12)
		s, d := src.Addr().As4(), dst.Addr().As4()
		b = append(append(b, s[:]...), d[:]...)
	} else {
		b = append(b, 0x21, 0x21, 0, 36)
		s, d := src.Addr().As16(), dst.Addr().As16()
		b = append(append(b, s[:]...), d[:]...)
	}
	b = binary.BigEndian.AppendUint16(b, src.Port())
	return binary.BigEndian.AppendUint16(b, dst.Port())
}
