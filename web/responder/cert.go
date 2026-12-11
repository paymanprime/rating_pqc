package responder

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

// CertSource loads the scanner certificate chain and key (PEM).
type CertSource interface {
	Load(ctx context.Context) (chainPEM, keyPEM []byte, err error)
}

// DirSource reads fullchain.pem and privkey.pem from a directory.
type DirSource struct{ Dir string }

// Load implements CertSource.
func (d DirSource) Load(context.Context) ([]byte, []byte, error) {
	c, err := os.ReadFile(filepath.Join(d.Dir, "fullchain.pem"))
	if err != nil {
		return nil, nil, err
	}
	k, err := os.ReadFile(filepath.Join(d.Dir, "privkey.pem"))
	return c, k, err
}

// Reloader keeps the current certificate and reloads it on a schedule. A failed
// reload keeps the previous certificate.
type Reloader struct {
	Src   CertSource
	Names []string
	Log   *slog.Logger
	cur   atomic.Pointer[tls.Certificate]
}

// Reload loads and checks the certificate once.
func (r *Reloader) Reload(ctx context.Context) error {
	chain, key, err := r.Src.Load(ctx)
	if err != nil {
		return err
	}
	c, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return err
	}
	if err := CheckCert(&c, r.Names, time.Now()); err != nil {
		return err
	}
	r.cur.Store(&c)
	return nil
}

// CheckCert enforces our own rules on the served chain: a P-384 leaf key, every
// name covered, not expired, and no P-256 key on any CA certificate in the
// chain (the Chrome rule from 15 March 2027, which we must pass ourselves).
func CheckCert(c *tls.Certificate, names []string, now time.Time) error {
	if len(c.Certificate) == 0 {
		return errors.New("responder cert: empty chain")
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return err
	}
	if k, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P384() {
		return errors.New("responder cert: leaf key must be ECDSA P-384")
	}
	if now.After(leaf.NotAfter) {
		return fmt.Errorf("responder cert: expired %s", leaf.NotAfter)
	}
	for _, n := range names {
		if err := leaf.VerifyHostname(n); err != nil {
			return fmt.Errorf("responder cert: %w", err)
		}
	}
	for _, der := range c.Certificate[1:] {
		ca, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		if k, ok := ca.PublicKey.(*ecdsa.PublicKey); ok && k.Curve == elliptic.P256() {
			return fmt.Errorf("responder cert: CA certificate %q has a P-256 key", ca.Subject.CommonName)
		}
	}
	return nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (r *Reloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := r.cur.Load(); c != nil {
		return c, nil
	}
	return nil, errors.New("responder: no certificate loaded")
}

// NotAfter returns the current leaf's expiry, or zero.
func (r *Reloader) NotAfter() time.Time {
	c := r.cur.Load()
	if c == nil || len(c.Certificate) == 0 {
		return time.Time{}
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return time.Time{}
	}
	return leaf.NotAfter
}

// Run reloads every interval until ctx ends.
func (r *Reloader) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := r.Reload(ctx); err != nil && r.Log != nil {
				r.Log.Error("certificate reload failed; keeping the current one", "err", err, "not_after", r.NotAfter())
			}
		}
	}
}

// S3Source reads the chain and key the renewal job wrote to the certificate
// bucket. Get is the object reader (awsapi.Client.GetObject in production).
type S3Source struct {
	Get              func(ctx context.Context, bucket, key string) ([]byte, error)
	Bucket           string
	ChainKey, KeyKey string
}

// Load implements CertSource.
func (s S3Source) Load(ctx context.Context) ([]byte, []byte, error) {
	c, err := s.Get(ctx, s.Bucket, s.ChainKey)
	if err != nil {
		return nil, nil, err
	}
	k, err := s.Get(ctx, s.Bucket, s.KeyKey)
	return c, k, err
}
