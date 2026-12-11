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
// Cases with a drop policy (L16, L17) first pass the hello through it.
func (p *PKI) ServeTLS(ln net.Listener) error {
	cfg := p.TLSConfig()
	for {
		raw, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go func() {
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
			c := p.screen(raw)
			if c == nil {
				return // dropped: closed without an answer
			}
			_ = tls.Server(c, cfg).Handshake()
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
