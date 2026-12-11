// Command selfcheck runs our own check against our own endpoint (acceptance
// test A-12, and the nightly certificate check): it connects as each pinned
// probe, reports the negotiated group and every certificate's key type in the
// served chain, and fails if the browser-like probe does not get
// X25519MLKEM768, the CNSA-level probe does not get SecP384r1MLKEM1024 (where
// the toolchain supports it), the leaf is not P-384, any CA certificate has a
// P-256 key, or the leaf expires within -min-days.
//
//	selfcheck -host p01.use1.scan.pqr.example [-addr 203.0.113.10:443] [-min-days 14]
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/paymanprime/rating_pqc/pki/keyclass"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
)

func main() {
	host := flag.String("host", "", "server name")
	addr := flag.String("addr", "", "address:port to connect to (default host:443)")
	minDays := flag.Int("min-days", 14, "fail if the leaf expires sooner")
	flag.Parse()
	if *host == "" {
		fmt.Fprintln(os.Stderr, "usage: selfcheck -host NAME [-addr IP:443] [-min-days N]")
		os.Exit(2)
	}
	if *addr == "" {
		*addr = net.JoinHostPort(*host, "443")
	}
	if err := run(*host, *addr, *minDays); err != nil {
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
	fmt.Println("PASS")
}

func run(host, addr string, minDays int) error {
	want := map[string]tls.CurveID{"P1a": tlsconfig.X25519MLKEM768, "P1b": tlsconfig.SecP384r1MLKEM1024}
	var failed bool
	for _, p := range []tlsconfig.Probe{tlsconfig.P1a, tlsconfig.P1b} {
		if p.Name == "P1b" && !tlsconfig.Supported(tlsconfig.SecP384r1MLKEM1024) {
			fmt.Println("P1b  skipped: this toolchain cannot offer SecP384r1MLKEM1024")
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		d := tls.Dialer{Config: p.ClientConfig(host)}
		c, err := d.DialContext(ctx, "tcp", addr)
		cancel()
		if err != nil {
			return fmt.Errorf("%s: %w", p.Name, err)
		}
		st := c.(*tls.Conn).ConnectionState()
		c.Close()
		g, ok := tlsconfig.NegotiatedGroup(st)
		name := "unknown (toolchain cannot report it)"
		if ok {
			name = tlsconfig.GroupName(uint16(g))
		}
		fmt.Printf("%s  negotiated %s\n", p.Name, name)
		if ok && g != want[p.Name] {
			fmt.Printf("     want %s\n", tlsconfig.GroupName(uint16(want[p.Name])))
			failed = true
		}
		if p.Name != "P1a" {
			continue
		}
		for i, cert := range st.PeerCertificates {
			class := keyclass.OfCert(cert)
			role := "leaf"
			if i > 0 {
				role = "CA  "
			}
			fmt.Printf("     %s %-11s %s (not after %s)\n", role, class, cert.Subject.CommonName, cert.NotAfter.Format("2006-01-02"))
			if i == 0 && class != "ecdsa-p384" {
				fmt.Println("     leaf key must be P-384")
				failed = true
			}
			if i > 0 && keyclass.IsP256(class) {
				fmt.Println("     a CA certificate in the served chain has a P-256 key")
				failed = true
			}
		}
		if len(st.PeerCertificates) > 0 {
			left := time.Until(st.PeerCertificates[0].NotAfter).Hours() / 24
			fmt.Printf("     leaf expires in %.0f days\n", left)
			if left < float64(minDays) {
				failed = true
			}
		}
	}
	if failed {
		return fmt.Errorf("%s does not pass our own check", host)
	}
	return nil
}
