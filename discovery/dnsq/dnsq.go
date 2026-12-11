// Package dnsq asks the VPC resolver for a name's A and AAAA records and keeps
// the CNAME chain the answers carry (Stage 1 plan, "DNS"). The standard
// library's resolver returns only the final canonical name, and a CDN often
// shows in the middle of the chain (*.edgekey.net before *.akamaiedge.net).
package dnsq

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

// Record types.
const (
	TypeA     = 1
	TypeCNAME = 5
	TypeAAAA  = 28
	typeOPT   = 41
)

// Answer is what a name resolved to.
type Answer struct {
	Name   string       `json:"name"`
	CNAMEs []string     `json:"cnames,omitempty"` // the chain, in order
	V4     []netip.Addr `json:"v4,omitempty"`
	V6     []netip.Addr `json:"v6,omitempty"`
	NX     bool         `json:"nx,omitempty"` // the name does not exist
}

// ErrServFail is a resolver failure other than "no such name".
var ErrServFail = errors.New("dns: resolver failure")

// Client queries one resolver.
type Client struct {
	Server  string // host:port; default the first nameserver in /etc/resolv.conf
	Timeout time.Duration
}

// SystemServer returns the first nameserver in /etc/resolv.conf.
func SystemServer() (string, error) {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "nameserver" {
			return net.JoinHostPort(f[1], "53"), nil
		}
	}
	return "", errors.New("dns: no nameserver in /etc/resolv.conf")
}

// Lookup returns the A and AAAA records of name and the CNAME chain.
func (c *Client) Lookup(ctx context.Context, name string) (Answer, error) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	a := Answer{Name: name}
	for _, qt := range []uint16{TypeA, TypeAAAA} {
		msg, err := c.exchange(ctx, name, qt)
		if err != nil {
			return a, err
		}
		r, err := Parse(msg)
		if err != nil {
			return a, err
		}
		switch r.RCode {
		case 0:
		case 3:
			a.NX = true
			return a, nil
		default:
			return a, fmt.Errorf("%w: rcode %d for %s", ErrServFail, r.RCode, name)
		}
		chain, addrs := r.Follow(name, qt)
		if len(chain) > len(a.CNAMEs) {
			a.CNAMEs = chain
		}
		if qt == TypeA {
			a.V4 = addrs
		} else {
			a.V6 = addrs
		}
	}
	return a, nil
}

func (c *Client) server() (string, error) {
	if c.Server != "" {
		return c.Server, nil
	}
	return SystemServer()
}

func (c *Client) exchange(ctx context.Context, name string, qtype uint16) ([]byte, error) {
	srv, err := c.server()
	if err != nil {
		return nil, err
	}
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	id := make([]byte, 2)
	_, _ = rand.Read(id)
	q, err := Query(binary.BigEndian.Uint16(id), name, qtype)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", srv)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		msg := buf[:n]
		if len(msg) < 12 || msg[0] != q[0] || msg[1] != q[1] || msg[2]&0x80 == 0 {
			continue // not our answer
		}
		if msg[2]&0x02 != 0 { // truncated: ask again over TCP
			return c.exchangeTCP(ctx, srv, q)
		}
		return append([]byte(nil), msg...), nil
	}
}

func (c *Client) exchangeTCP(ctx context.Context, srv string, q []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", srv)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(conn, msg); err != nil {
		return nil, err
	}
	if len(msg) < 12 || msg[0] != q[0] || msg[1] != q[1] {
		return nil, errors.New("dns: TCP answer does not match the query")
	}
	return msg, nil
}

// Query encodes a recursive query with an EDNS0 OPT record (4096-byte UDP).
func Query(id uint16, name string, qtype uint16) ([]byte, error) {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(b[10:], 1)     // ARCOUNT
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(l) == 0 || len(l) > 63 {
			return nil, fmt.Errorf("dns: bad label in %q", name)
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	// OPT: root name, type 41, class = UDP size, TTL 0, no data.
	b = append(b, 0, 0, typeOPT, 0x10, 0x00, 0, 0, 0, 0, 0, 0)
	if len(b) > 512 {
		return nil, errors.New("dns: query too long")
	}
	return b, nil
}

// RR is one answer record.
type RR struct {
	Name  string
	Type  uint16
	Addr  netip.Addr // A or AAAA
	Alias string     // CNAME target
}

// Response is a parsed answer section.
type Response struct {
	RCode   int
	Answers []RR
}

var errMalformed = errors.New("dns: malformed message")

// Parse decodes a response's header and answer section. It never panics.
func Parse(msg []byte) (Response, error) {
	var r Response
	if len(msg) < 12 {
		return r, errMalformed
	}
	r.RCode = int(msg[3] & 0x0F)
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := readName(msg, off)
		if err != nil {
			return r, err
		}
		off = n + 4
		if off > len(msg) {
			return r, errMalformed
		}
	}
	for i := 0; i < an && i < 256; i++ {
		name, n, err := readName(msg, off)
		if err != nil {
			return r, err
		}
		if n+10 > len(msg) {
			return r, errMalformed
		}
		typ := binary.BigEndian.Uint16(msg[n:])
		rdl := int(binary.BigEndian.Uint16(msg[n+8:]))
		rd := n + 10
		if rd+rdl > len(msg) {
			return r, errMalformed
		}
		rr := RR{Name: name, Type: typ}
		switch typ {
		case TypeA:
			if rdl == 4 {
				rr.Addr = netip.AddrFrom4([4]byte(msg[rd : rd+4]))
			}
		case TypeAAAA:
			if rdl == 16 {
				rr.Addr = netip.AddrFrom16([16]byte(msg[rd : rd+16]))
			}
		case TypeCNAME:
			if t, _, err := readName(msg, rd); err == nil {
				rr.Alias = t
			}
		}
		r.Answers = append(r.Answers, rr)
		off = rd + rdl
	}
	return r, nil
}

// Follow walks the CNAME chain from name and returns it with the addresses
// of type qtype at its end.
func (r Response) Follow(name string, qtype uint16) ([]string, []netip.Addr) {
	cur := strings.ToLower(name)
	var chain []string
	for hops := 0; hops < 16; hops++ {
		next := ""
		for _, rr := range r.Answers {
			if rr.Type == TypeCNAME && rr.Name == cur && rr.Alias != "" {
				next = rr.Alias
				break
			}
		}
		if next == "" {
			break
		}
		chain = append(chain, next)
		cur = next
	}
	var addrs []netip.Addr
	for _, rr := range r.Answers {
		if rr.Type == qtype && rr.Name == cur && rr.Addr.IsValid() {
			addrs = append(addrs, rr.Addr)
		}
	}
	return chain, addrs
}

// readName decodes a possibly compressed name at off and returns it, lower
// case without the trailing dot, and the offset after it in the message.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	end := -1
	total := 0
	for jumps := 0; ; {
		if off >= len(msg) {
			return "", 0, errMalformed
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), end, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errMalformed
			}
			if end < 0 {
				end = off + 2
			}
			jumps++
			if jumps > 64 {
				return "", 0, errMalformed
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
		case l > 63:
			return "", 0, errMalformed
		default:
			if off+1+l > len(msg) {
				return "", 0, errMalformed
			}
			total += l + 1
			if total > 255 {
				return "", 0, errMalformed
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
}
