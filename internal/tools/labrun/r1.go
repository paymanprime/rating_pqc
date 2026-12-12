package labrun

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/probe/dnskey"
	"github.com/paymanprime/rating_pqc/probe/mailprobe"
	"github.com/paymanprime/rating_pqc/probe/oidcprobe"
	"github.com/paymanprime/rating_pqc/probe/sshprobe"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/verify/config"
)

// The R1 probes in an expected file (Stage 3 plan, "The lab now gates on all 40").
const (
	ProbeSSH    = "ssh"
	ProbeSMTP   = "smtp"
	ProbeDNSSEC = "dnssec"
	ProbeOIDC   = "oidc"
)

func r1Probes(ps []string) []string {
	var out []string
	for _, p := range ps {
		switch p {
		case ProbeSSH, ProbeSMTP, ProbeDNSSEC, ProbeOIDC:
			out = append(out, p)
		}
	}
	return out
}

// pqHostKey reports a post-quantum SSH host-key algorithm by name.
func pqHostKey(name string) bool {
	n := strings.ToLower(name)
	for _, s := range []string{"mldsa", "ml-dsa", "slhdsa", "slh-dsa", "sphincs", "falcon"} {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

// SSHChoice is the method a mainstream client (the default profile's
// OpenSSH 10 order) would choose from a server's offer.
func SSHChoice(offered []string) string {
	p, err := score.LookupProfile(score.DefaultProfile)
	if err != nil {
		return ""
	}
	for _, c := range p.SSHOrder {
		for _, o := range offered {
			if o == c {
				return c
			}
		}
	}
	return ""
}

func jwsAlg(k oidcprobe.Key) string {
	if k.Alg != "" {
		return k.Alg
	}
	switch {
	case k.ProfAlg == "ecdsa" && k.Param == "P-256":
		return "ES256"
	case k.ProfAlg == "ecdsa" && k.Param == "P-384":
		return "ES384"
	case k.ProfAlg == "ecdsa" && k.Param == "P-521":
		return "ES512"
	case k.ProfAlg == "rsa":
		return "RS256"
	case k.ProfAlg == "ed25519" || k.ProfAlg == "ed448":
		return "EdDSA"
	}
	return k.Param
}

// observeR1 runs the SSH, mail, DNSSEC and identity-provider probes the
// production probe hosts run (package prober uses the same packages).
func (e *Env) observeR1(ctx context.Context, probes []string, t Target, addr netip.Addr, timeout time.Duration) (map[string]string, error) {
	out := map[string]string{}
	ap := netip.AddrPortFrom(addr, uint16(t.Port)).String()
	var errs []error
	for _, p := range probes {
		switch p {
		case ProbeSSH:
			c, err := net.DialTimeout("tcp", ap, timeout)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			_ = c.SetDeadline(time.Now().Add(timeout))
			r, err := sshprobe.ExchangeAs(c, sshprobe.VersionFor("lab.test"))
			c.Close()
			if r == nil {
				errs = append(errs, err)
				continue
			}
			out["ssh.kex"] = SSHChoice(r.Offer.Kex)
			out["ssh.offer"] = strings.Join(r.Offer.Kex, ",")
			if t.Export != "" {
				verifyExport(out, t.Export, func(e *config.Export) config.Result { return config.VerifySSH(e, sshprobe.Methods(r.Offer.Kex)) })
			}
			pq := false
			for _, h := range r.Offer.HostKey {
				pq = pq || pqHostKey(h)
			}
			if r.Key != nil {
				out["ssh.hostkey"] = r.Key.Type
				pq = pq || pqHostKey(r.Key.Type)
			}
			out["ssh.hostkey.pq"] = strconv.FormatBool(pq)
			if err != nil {
				out["ssh.error"] = err.Error()
			}
		case ProbeSMTP:
			c, err := net.DialTimeout("tcp", ap, timeout)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			_ = c.SetDeadline(time.Now().Add(timeout))
			s, err := mailprobe.Handshake(c, "probe.lab.test")
			if err != nil {
				c.Close()
				if errors.Is(err, mailprobe.ErrNoStartTLS) {
					out["smtp.starttls"] = "false"
					continue
				}
				errs = append(errs, err)
				continue
			}
			out["smtp.starttls"] = "true"
			used := false
			over := &tlsprobe.Prober{HandshakeTimeout: timeout, Dial: func(context.Context, string, string) (net.Conn, error) {
				if used {
					return nil, errors.New("used")
				}
				used = true
				return s.Conn, nil
			}}
			r := over.Run(ctx, tlsconfig.P1a, tlsprobe.Target{Addr: addr, Port: uint16(t.Port), SNI: t.SNI})
			c.Close()
			out["smtp.outcome"] = r.Outcome
			if r.Outcome == tlsprobe.OK {
				out["smtp.group"] = groupName(r.CurveID)
				out["smtp.version"] = version(r.Version)
				out["smtp.hrr"] = strconv.FormatBool(r.HRR)
			}
		case ProbeDNSSEC:
			// The lab's servers are authoritative for lab.test: the zone is the
			// target's name without its first label.
			zone := t.SNI
			if _, rest, ok := strings.Cut(zone, "."); ok {
				zone = rest
			}
			r, err := dnskey.Lookup(ap, zone, timeout)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			set := map[int]bool{}
			for _, k := range r.Keys {
				set[int(k.Algorithm)] = true
			}
			var algs []int
			for a := range set {
				algs = append(algs, a)
			}
			sort.Ints(algs)
			var ss []string
			for _, a := range algs {
				ss = append(ss, strconv.Itoa(a))
			}
			out["dnssec.algorithms"] = strings.Join(ss, ",")
		case ProbeOIDC:
			// Every name resolves to the target; the lab's certificates are its
			// own, so they are not checked here (the TLS probes test that).
			d := &net.Dialer{Timeout: timeout}
			client := &http.Client{Timeout: timeout, Transport: &http.Transport{
				DialContext:     func(ctx context.Context, n, _ string) (net.Conn, error) { return d.DialContext(ctx, n, ap) },
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // the lab's own self-signed server
			}}
			domain := t.SNI
			if _, rest, ok := strings.Cut(domain, "."); ok {
				domain = rest
			}
			r, err := oidcprobe.Probe(ctx, client, "https://"+t.SNI, []string{domain})
			if err != nil {
				errs = append(errs, err)
				continue
			}
			set := map[string]bool{}
			for _, k := range r.Keys {
				set[jwsAlg(k)] = true
			}
			var algs []string
			for a := range set {
				algs = append(algs, a)
			}
			sort.Strings(algs)
			out["oidc.algs"] = strings.Join(algs, ",")
		}
	}
	if len(out) == 0 && len(errs) > 0 {
		return nil, fmt.Errorf("%v", errors.Join(errs...))
	}
	return out, nil
}
