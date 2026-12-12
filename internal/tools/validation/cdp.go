package validation

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // the WebSocket handshake's accept key (RFC 6455) is defined with SHA-1
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// A small Chrome DevTools Protocol client for V6's harness: it starts
// headless Chrome, speaks the protocol over a WebSocket (RFC 6455, client
// side, text frames), and loads pages in fresh browser contexts.

// Chrome is a running headless Chrome.
type Chrome struct {
	cmd  *exec.Cmd
	dir  string
	ws   *wsConn
	mu   sync.Mutex
	next int
	wait map[int]chan cdpReply
	ev   chan cdpEvent
	done chan struct{}
}

type cdpReply struct {
	Result json.RawMessage
	Err    error
}

type cdpEvent struct {
	Method    string          `json:"method"`
	Params    json.RawMessage `json:"params"`
	SessionID string          `json:"sessionId"`
}

var devtoolsRE = regexp.MustCompile(`DevTools listening on (ws://\S+)`)

// StartChrome starts Chrome with a fresh profile directory. noSandbox is
// for running as root in tests only.
func StartChrome(ctx context.Context, path string, noSandbox bool) (*Chrome, error) {
	return StartChromeWith(ctx, path, noSandbox, nil, nil)
}

// StartChromeWith starts Chrome with extra flags and environment (Stage 5's
// dated-rule check: a host-resolver rule for the lab's names, and a HOME
// whose NSS database trusts the lab's roots).
func StartChromeWith(ctx context.Context, path string, noSandbox bool, flags, env []string) (*Chrome, error) {
	dir, err := os.MkdirTemp("", "pqr-v6-chrome-")
	if err != nil {
		return nil, err
	}
	args := append([]string{"--headless=new", "--no-first-run", "--no-default-browser-check", "--disable-gpu", "--disable-extensions",
		"--disable-background-networking", "--disable-sync", "--disable-component-update", "--remote-debugging-port=0",
		"--user-data-dir=" + dir}, flags...)
	args = append(args, "about:blank")
	if noSandbox {
		args = append([]string{"--no-sandbox"}, args...)
	}
	cmd := exec.Command(path, args...)
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	c := &Chrome{cmd: cmd, dir: dir, wait: map[int]chan cdpReply{}, ev: make(chan cdpEvent, 256), done: make(chan struct{})}
	found := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			if m := devtoolsRE.FindStringSubmatch(sc.Text()); m != nil {
				select {
				case found <- m[1]:
				default:
				}
			}
		}
	}()
	select {
	case u := <-found:
		ws, err := dialWS(ctx, u)
		if err != nil {
			c.Close()
			return nil, err
		}
		c.ws = ws
		go c.read()
		return c, nil
	case <-time.After(30 * time.Second):
		c.Close()
		return nil, errors.New("v6: Chrome did not start its DevTools endpoint")
	case <-ctx.Done():
		c.Close()
		return nil, ctx.Err()
	}
}

// Close stops Chrome and removes its profile.
func (c *Chrome) Close() {
	if c.ws != nil {
		c.ws.conn.Close()
	}
	if c.cmd.Process != nil {
		_ = syscall.Kill(-c.cmd.Process.Pid, syscall.SIGKILL)
		_ = c.cmd.Wait()
	}
	os.RemoveAll(c.dir)
}

func (c *Chrome) read() {
	defer close(c.done)
	for {
		b, err := c.ws.readMessage()
		if err != nil {
			c.mu.Lock()
			for id, ch := range c.wait {
				ch <- cdpReply{Err: err}
				delete(c.wait, id)
			}
			c.mu.Unlock()
			return
		}
		var m struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
			cdpEvent
		}
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		if m.ID != 0 {
			c.mu.Lock()
			ch := c.wait[m.ID]
			delete(c.wait, m.ID)
			c.mu.Unlock()
			if ch != nil {
				r := cdpReply{Result: m.Result}
				if m.Error != nil {
					r.Err = errors.New(m.Error.Message)
				}
				ch <- r
			}
			continue
		}
		select {
		case c.ev <- m.cdpEvent:
		default: // nobody is listening for this many events
		}
	}
}

// Call sends one command, in a session if one is given.
func (c *Chrome) Call(ctx context.Context, session, method string, params any, out any) error {
	c.mu.Lock()
	c.next++
	id := c.next
	ch := make(chan cdpReply, 1)
	c.wait[id] = ch
	c.mu.Unlock()
	msg := map[string]any{"id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	if session != "" {
		msg["sessionId"] = session
	}
	b, _ := json.Marshal(msg)
	if err := c.ws.writeText(b); err != nil {
		return err
	}
	select {
	case r := <-ch:
		if r.Err != nil {
			return fmt.Errorf("%s: %w", method, r.Err)
		}
		if out != nil {
			return json.Unmarshal(r.Result, out)
		}
		return nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.wait, id)
		c.mu.Unlock()
		return ctx.Err()
	}
}

// Version is Chrome's product string and major version.
func (c *Chrome) Version(ctx context.Context) (string, int, error) {
	var v struct {
		Product string `json:"product"`
	}
	if err := c.Call(ctx, "", "Browser.getVersion", nil, &v); err != nil {
		return "", 0, err
	}
	_, ver, _ := strings.Cut(v.Product, "/")
	major, _ := strconv.Atoi(strings.Split(ver, ".")[0])
	return v.Product, major, nil
}

// Load is one page load's outcome.
type Load struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"` // net::ERR_..., as Chrome reports it
	Cert  bool   `json:"cert_error"`      // the failure is a certificate error
}

// LoadPage loads a URL in a fresh browser context and reports whether it
// loaded or why it failed.
func (c *Chrome) LoadPage(ctx context.Context, u string, timeout time.Duration) (Load, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var bc struct {
		ID string `json:"browserContextId"`
	}
	if err := c.Call(ctx, "", "Target.createBrowserContext", map[string]any{"disposeOnDetach": true}, &bc); err != nil {
		return Load{}, err
	}
	defer func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ccancel()
		_ = c.Call(cctx, "", "Target.disposeBrowserContext", map[string]any{"browserContextId": bc.ID}, nil)
	}()
	var tgt struct {
		ID string `json:"targetId"`
	}
	if err := c.Call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank", "browserContextId": bc.ID}, &tgt); err != nil {
		return Load{}, err
	}
	var att struct {
		Session string `json:"sessionId"`
	}
	if err := c.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": tgt.ID, "flatten": true}, &att); err != nil {
		return Load{}, err
	}
	if err := c.Call(ctx, att.Session, "Page.enable", nil, nil); err != nil {
		return Load{}, err
	}
	var nav struct {
		ErrorText string `json:"errorText"`
	}
	if err := c.Call(ctx, att.Session, "Page.navigate", map[string]any{"url": u}, &nav); err != nil {
		if ctx.Err() != nil {
			return Load{Error: "timeout"}, nil
		}
		return Load{}, err
	}
	if nav.ErrorText != "" {
		return Load{Error: nav.ErrorText, Cert: strings.HasPrefix(nav.ErrorText, "net::ERR_CERT_") ||
			strings.Contains(nav.ErrorText, "SSL") || strings.Contains(nav.ErrorText, "CERT")}, nil
	}
	for {
		select {
		case e := <-c.ev:
			if e.SessionID == att.Session && e.Method == "Page.loadEventFired" {
				return Load{OK: true}, nil
			}
		case <-ctx.Done():
			// The navigation committed; a page that never finishes loading
			// still loaded as far as the certificate goes.
			return Load{OK: true, Error: "load event timeout"}, nil
		}
	}
}

// ---------------------------------------------------------------- a WebSocket client

type wsConn struct {
	conn net.Conn
	r    *bufio.Reader
	wmu  sync.Mutex
}

func dialWS(ctx context.Context, raw string) (*wsConn, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "ws" {
		return nil, fmt.Errorf("v6: DevTools URL %q", raw)
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return nil, fmt.Errorf("v6: DevTools on %s, not this machine", host)
	}
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	keyb := make([]byte, 16)
	_, _ = rand.Read(keyb)
	key := base64.StdEncoding.EncodeToString(keyb)
	req := "GET " + u.RequestURI() + " HTTP/1.1\r\nHost: " + u.Host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, err
	}
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodGet})
	if err != nil {
		conn.Close()
		return nil, err
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) //nolint:gosec
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		conn.Close()
		return nil, fmt.Errorf("v6: WebSocket handshake refused (%d)", resp.StatusCode)
	}
	return &wsConn{conn: conn, r: r}, nil
}

// writeText sends one masked text frame.
func (w *wsConn) writeText(b []byte) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	return w.writeFrame(0x1, b)
}

func (w *wsConn) writeFrame(op byte, b []byte) error {
	h := []byte{0x80 | op}
	switch n := len(b); {
	case n < 126:
		h = append(h, 0x80|byte(n))
	case n < 65536:
		h = append(h, 0x80|126, byte(n>>8), byte(n))
	default:
		h = append(h, 0x80|127)
		h = binary.BigEndian.AppendUint64(h, uint64(n))
	}
	mask := make([]byte, 4)
	_, _ = rand.Read(mask)
	h = append(h, mask...)
	p := make([]byte, len(b))
	for i := range b {
		p[i] = b[i] ^ mask[i%4]
	}
	_, err := w.conn.Write(append(h, p...))
	return err
}

// maxMessage bounds what Chrome may send in one message.
const maxMessage = 64 << 20

func (w *wsConn) readMessage() ([]byte, error) {
	var msg []byte
	for {
		h := make([]byte, 2)
		if _, err := io.ReadFull(w.r, h); err != nil {
			return nil, err
		}
		fin, op, masked := h[0]&0x80 != 0, h[0]&0x0f, h[1]&0x80 != 0
		n := uint64(h[1] & 0x7f)
		switch n {
		case 126:
			b := make([]byte, 2)
			if _, err := io.ReadFull(w.r, b); err != nil {
				return nil, err
			}
			n = uint64(binary.BigEndian.Uint16(b))
		case 127:
			b := make([]byte, 8)
			if _, err := io.ReadFull(w.r, b); err != nil {
				return nil, err
			}
			n = binary.BigEndian.Uint64(b)
		}
		if n > maxMessage || uint64(len(msg))+n > maxMessage {
			return nil, errors.New("v6: a DevTools message is too large")
		}
		var mask []byte
		if masked {
			mask = make([]byte, 4)
			if _, err := io.ReadFull(w.r, mask); err != nil {
				return nil, err
			}
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(w.r, p); err != nil {
			return nil, err
		}
		for i := range p {
			if masked {
				p[i] ^= mask[i%4]
			}
		}
		switch op {
		case 0x8: // close
			return nil, io.EOF
		case 0x9: // ping
			w.wmu.Lock()
			err := w.writeFrame(0xA, p)
			w.wmu.Unlock()
			if err != nil {
				return nil, err
			}
			continue
		case 0xA: // pong
			continue
		}
		msg = append(msg, p...)
		if fin {
			return msg, nil
		}
	}
}
