// Command labgo runs the Go TLS servers of the Stage 2 lab (Stage 2 plan,
// Appendix "Lab configurations", 14 and 15): each -serve flag starts one
// listener in one mode, with a self-signed P-384 certificate.
//
//	labgo -serve :443=hybrid-only -serve :8443=client-first   (configuration 14)
//	GODEBUG=tlsmlkem=0 labgo -serve :443=defaults              (configuration 15)
//
// Modes:
//
//	defaults      Go's server defaults
//	hybrid-only   X25519MLKEM768 and the other hybrid groups only: refuses classical-only clients
//	client-first  only the group the client lists first: follows the client's order by construction
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

type serves []string

func (s *serves) String() string     { return strings.Join(*s, ",") }
func (s *serves) Set(v string) error { *s = append(*s, v); return nil }

func main() {
	var ss serves
	flag.Var(&ss, "serve", "addr=mode; repeatable")
	name := flag.String("name", "lab.test", "certificate name")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cert, err := selfSigned(*name)
	if err != nil {
		log.Error("certificate", "err", err)
		os.Exit(1)
	}
	if len(ss) == 0 {
		log.Error("no -serve")
		os.Exit(2)
	}
	errs := make(chan error, len(ss))
	for _, s := range ss {
		addr, mode, ok := strings.Cut(s, "=")
		cfg, err := config(mode, cert)
		if !ok || err != nil {
			log.Error("bad -serve", "value", s, "err", err)
			os.Exit(2)
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Error("listen", "err", err)
			os.Exit(1)
		}
		log.Info("serving", "addr", addr, "mode", mode, "godebug", os.Getenv("GODEBUG"))
		go func() { errs <- serve(ln, cfg) }()
	}
	log.Error("stopped", "err", <-errs)
	os.Exit(1)
}

func config(mode string, c tls.Certificate) (*tls.Config, error) {
	base := &tls.Config{Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS12}
	switch mode {
	case "defaults":
		return base, nil
	case "hybrid-only":
		base.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.CurveID(0x11EB), tls.CurveID(0x11ED)}
		return base, nil
	case "client-first":
		return &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if len(h.SupportedCurves) == 0 {
				return nil, errors.New("no groups offered")
			}
			return &tls.Config{Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS12, CurvePreferences: h.SupportedCurves[:1]}, nil
		}}, nil
	}
	return nil, fmt.Errorf("mode %q", mode)
}

func serve(ln net.Listener, cfg *tls.Config) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			_ = tls.Server(c, cfg).Handshake()
			_ = c.Close()
		}()
	}
}

func selfSigned(name string) (tls.Certificate, error) {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tm := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tm, tm, &k.PublicKey, k)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, nil
}
