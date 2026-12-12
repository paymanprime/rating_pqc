// Package mailprobe opens an SMTP session to a mail exchanger, asks for
// STARTTLS, and hands back the connection at the point where the TLS
// ClientHello is due, so the ordinary P1a probe runs over it. It also wraps
// the connection to note whether the server answered with a HelloRetryRequest,
// because many mail servers send a post-quantum share only after a retry.
package mailprobe

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Helo is the name we give in EHLO; it resolves to our probe addresses and
// its web page is the probing notice. The prober sets it to the probe host's
// own name, whose reverse DNS and web page identify us.
var Helo = "probe.pqr.example"

var ErrNoStartTLS = errors.New("server does not offer STARTTLS")

// ErrInjection: the server sent bytes after the 220 that answers STARTTLS
// and before the handshake. The probe stops there.
var ErrInjection = errors.New("server sent data after 220 to STARTTLS")

const maxReply = 64 << 10 // bytes we read in one SMTP reply

// Session is an SMTP conversation stopped just before TLS.
type Session struct {
	Conn     net.Conn // positioned for the ClientHello; wrap it with tls.Client
	Greeting string
	EHLO     []string
}

// StartTLS dials addr (host:25), sends EHLO and STARTTLS, and returns the
// connection ready for the TLS handshake.
func StartTLS(addr string, timeout time.Duration) (*Session, error) {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(timeout))
	s, err := Handshake(c, Helo)
	if err != nil {
		c.Close()
		return nil, err
	}
	return s, nil
}

// Handshake runs the SMTP conversation on an established connection, as
// helo, up to the 220 that answers STARTTLS. It never sends MAIL FROM.
func Handshake(c net.Conn, helo string) (*Session, error) {
	br := bufio.NewReader(io.LimitReader(c, 4*maxReply))
	code, lines, err := reply(br)
	if err != nil {
		return nil, err
	}
	if code != 220 {
		return nil, fmt.Errorf("greeting %d %v", code, lines)
	}
	s := &Session{Greeting: strings.Join(lines, " ")}
	if _, err := fmt.Fprintf(c, "EHLO %s\r\n", helo); err != nil {
		return nil, err
	}
	if code, s.EHLO, err = reply(br); err != nil || code != 250 {
		return nil, fmt.Errorf("EHLO: %d %v", code, err)
	}
	found := false
	for _, l := range s.EHLO {
		found = found || strings.EqualFold(strings.TrimSpace(l), "STARTTLS")
	}
	if !found {
		fmt.Fprintf(c, "QUIT\r\n")
		return nil, ErrNoStartTLS
	}
	if _, err := fmt.Fprintf(c, "STARTTLS\r\n"); err != nil {
		return nil, err
	}
	if code, _, err = reply(br); err != nil || code != 220 {
		return nil, fmt.Errorf("STARTTLS: %d %v", code, err)
	}
	// Nothing may follow the 220 before TLS starts; bytes buffered here would be
	// a command-injection attempt (the STARTTLS plaintext-injection class of bug).
	if br.Buffered() > 0 {
		return nil, ErrInjection
	}
	s.Conn = c
	return s, nil
}

// reply reads one possibly multi-line SMTP reply (RFC 5321, Section 4.2).
func reply(br *bufio.Reader) (int, []string, error) {
	var lines []string
	n, first := 0, 0
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return 0, nil, err
		}
		if n += len(l); n > maxReply {
			return 0, nil, errors.New("reply too long")
		}
		l = strings.TrimRight(l, "\r\n")
		if len(l) < 3 {
			return 0, nil, fmt.Errorf("malformed reply line %q", l)
		}
		// Exactly three digits (RFC 5321, 4.2), the same on every line of
		// a multi-line reply. ("-01" once parsed as -1.)
		code := 0
		for _, c := range []byte(l[:3]) {
			if c < '0' || c > '9' {
				return 0, nil, fmt.Errorf("malformed reply code %q", l)
			}
			code = 10*code + int(c-'0')
		}
		if len(lines) > 0 && code != first {
			return 0, nil, fmt.Errorf("reply code changed within a reply: %q", l)
		}
		first = code
		lines = append(lines, strings.TrimSpace(l[min(4, len(l)):]))
		if len(l) == 3 || l[3] == ' ' {
			return code, lines, nil
		}
		if l[3] != '-' {
			return 0, nil, fmt.Errorf("malformed reply line %q", l)
		}
	}
}

var hrrRandom = sha256.Sum256([]byte("HelloRetryRequest"))

// Sniff wraps a connection and notes, from the server's first handshake
// message, whether it was a HelloRetryRequest and which group it named.
type Sniff struct {
	net.Conn
	buf     []byte
	done    bool
	Retried bool
	Group   uint16 // group in the first ServerHello or HelloRetryRequest key_share
}

func (s *Sniff) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if !s.done && n > 0 {
		s.buf = append(s.buf, p[:n]...)
		s.inspect()
	}
	return n, err
}

func (s *Sniff) inspect() {
	b := s.buf
	if len(b) < 5 {
		return
	}
	if b[0] != 22 {
		s.done = true
		return
	}
	n := int(binary.BigEndian.Uint16(b[3:5]))
	if len(b) < 5+n || n < 4+38 {
		if len(b) > 1<<15 {
			s.done = true
		}
		return
	}
	s.done = true
	m := b[5 : 5+n]
	if m[0] != 2 {
		return
	}
	body := m[4:]
	s.Retried = bytes.Equal(body[2:34], hrrRandom[:])
	sid := int(body[34])
	off := 35 + sid + 3
	if len(body) < off+2 {
		return
	}
	ext := body[off+2:]
	for len(ext) >= 4 {
		t, l := binary.BigEndian.Uint16(ext), int(binary.BigEndian.Uint16(ext[2:]))
		if len(ext) < 4+l {
			return
		}
		if t == 51 && l >= 2 {
			s.Group = binary.BigEndian.Uint16(ext[4:])
		}
		ext = ext[4+l:]
	}
}
