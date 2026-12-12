// Package aia fetches a missing issuer certificate from the URL in a
// certificate's authority-information-access extension (Stage 1 plan,
// Section 5.4): over HTTP or HTTPS, through the address guard and the rate
// limiter, with a 5-second timeout and a 64 KB limit, following no redirects,
// accepting a DER certificate or a certs-only PKCS#7 bundle. Results are
// cached by URL for 24 hours. Fetches run on the probe hosts only.
package aia

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rating_pqc/probe/guard"
	"github.com/paymanprime/rating_pqc/probe/ratelimit"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

// Limits from the plan.
const (
	Timeout  = 5 * time.Second
	MaxBytes = 64 << 10
	CacheTTL = 24 * time.Hour
	MaxCerts = 8 // certificates kept from one bundle
	// MaxFetchesPerEndpoint bounds the fetches made for one endpoint.
	MaxFetchesPerEndpoint = 2
)

// Fetcher fetches issuer certificates. It is safe for concurrent use.
type Fetcher struct {
	// Resolve looks a name up. CheckName and CheckAddr are the guard's two
	// checks: the name before resolution, every address the answer gives.
	Resolve   func(ctx context.Context, host string) ([]netip.Addr, error)
	CheckName func(host string) error
	CheckAddr func(netip.Addr) error
	Limiter   *ratelimit.Limiter
	UserAgent string
	Now       func() time.Time

	mu    sync.Mutex
	cache map[string]entry
}

type entry struct {
	certs   [][]byte
	err     error
	expires time.Time
}

func (f *Fetcher) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

// Fetch returns the DER certificates at u.
func (f *Fetcher) Fetch(ctx context.Context, u string) ([][]byte, error) {
	f.mu.Lock()
	if e, ok := f.cache[u]; ok && f.now().Before(e.expires) {
		f.mu.Unlock()
		return e.certs, e.err
	}
	f.mu.Unlock()
	certs, err := f.fetch(ctx, u)
	if ctx.Err() == nil { // cache answers, not our own cancellations
		f.mu.Lock()
		if f.cache == nil {
			f.cache = map[string]entry{}
		}
		f.cache[u] = entry{certs, err, f.now().Add(CacheTTL)}
		f.mu.Unlock()
	}
	return certs, err
}

func (f *Fetcher) fetch(ctx context.Context, raw string) ([][]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("aia: unsupported URL %q", raw)
	}
	host := strings.ToLower(u.Hostname())
	if _, err := netip.ParseAddr(host); err != nil {
		if err := f.CheckName(host); err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return nil, fmt.Errorf("aia: bad port in %q", raw)
	}
	dial := tlsprobe.GuardedDial(f.CheckAddr, Timeout)
	tr := &http.Transport{
		Proxy:                  nil,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
		TLSHandshakeTimeout:    Timeout,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			addrs, err := f.resolve(ctx, host)
			if err != nil {
				return nil, err
			}
			var last error
			for _, a := range addrs {
				ap := netip.AddrPortFrom(a, uint16(p))
				if f.Limiter != nil {
					rel, err := f.Limiter.Acquire(ctx, ap, host, false)
					if err != nil {
						return nil, err
					}
					c, err := dial(ctx, "tcp", ap.String())
					rel()
					if err == nil {
						return c, nil
					}
					last = err
					continue
				}
				c, err := dial(ctx, "tcp", ap.String())
				if err == nil {
					return c, nil
				}
				last = err
			}
			return nil, last
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	if f.UserAgent != "" {
		req.Header.Set("User-Agent", f.UserAgent)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("aia: HTTP %d from %s", resp.StatusCode, raw)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxBytes {
		return nil, fmt.Errorf("aia: response from %s is over %d bytes", raw, MaxBytes)
	}
	return Parse(body)
}

// resolve applies the guard's first check to every address in the answer:
// an answer containing any refused address is refused whole.
func (f *Fetcher) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		if err := f.CheckAddr(a); err != nil {
			return nil, err
		}
		return []netip.Addr{a}, nil
	}
	addrs, err := f.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	var v4 []netip.Addr
	for _, a := range addrs {
		if err := f.CheckAddr(a); err != nil {
			return nil, err
		}
		if a.Unmap().Is4() {
			v4 = append(v4, a.Unmap())
		}
	}
	if len(v4) == 0 {
		return nil, fmt.Errorf("aia: %s has no IPv4 address; IPv6 is not probed in this release", host)
	}
	return v4, nil
}

var (
	oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	errFormat     = errors.New("aia: neither a DER certificate nor a certs-only PKCS#7 bundle")
)

// Parse accepts one DER certificate or a certs-only PKCS#7 SignedData and
// returns the DER of each certificate, at most MaxCerts.
func Parse(b []byte) ([][]byte, error) {
	if c, err := x509.ParseCertificate(b); err == nil {
		return [][]byte{c.Raw}, nil
	}
	var ci struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if rest, err := asn1.Unmarshal(b, &ci); err != nil || len(rest) > 0 || !ci.Type.Equal(oidSignedData) {
		return nil, errFormat
	}
	// SignedData is a SEQUENCE; the certificates are its [0] IMPLICIT element.
	// (An optional RawValue field would match any element, so walk them.)
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(ci.Content.Bytes, &seq); err != nil || len(rest) > 0 || seq.Tag != asn1.TagSequence {
		return nil, errFormat
	}
	var certSet []byte
	for elems := seq.Bytes; len(elems) > 0; {
		var e asn1.RawValue
		var err error
		if elems, err = asn1.Unmarshal(elems, &e); err != nil {
			return nil, errFormat
		}
		if e.Class == asn1.ClassContextSpecific && e.Tag == 0 {
			certSet = e.Bytes
		}
	}
	var out [][]byte
	rest := certSet
	for len(rest) > 0 && len(out) < MaxCerts {
		var rv asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &rv)
		if err != nil {
			return nil, errFormat
		}
		c, err := x509.ParseCertificate(rv.FullBytes)
		if err != nil {
			continue // other certificate choices are skipped
		}
		out = append(out, c.Raw)
	}
	if len(out) == 0 {
		return nil, errFormat
	}
	return out, nil
}

// ErrRefused is returned when the guard refuses the issuer's host.
var ErrRefused = guard.ErrRefused
