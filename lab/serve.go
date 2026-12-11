package lab

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"time"
)

// ServeTLS accepts connections on ln and completes each handshake with the
// case its SNI names, then closes it: the lab sends no application data.
func (p *PKI) ServeTLS(ln net.Listener) error {
	tl := tls.NewListener(ln, p.TLSConfig())
	for {
		c, err := tl.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go func() {
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}()
	}
}

// ServeAIA serves the issuer files on ln.
func (p *PKI) ServeAIA(ln net.Listener) error {
	srv := &http.Server{Handler: p.AIAHandler(), ReadHeaderTimeout: 5 * time.Second}
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
