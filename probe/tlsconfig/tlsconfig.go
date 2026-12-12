// Package tlsconfig holds the TLS client configurations our probes use and the
// tools that prove what they put on the wire.
//
// Go 1.27.5 changed the default TLS client's key shares and group order. A probe
// meant to behave like a browser must not change behaviour in a patch release,
// so three controls apply (Stage 0 plan, section "Pinning the toolchain and TLS
// behaviour"):
//
//  1. go.mod pins the toolchain;
//  2. every probe sets CurvePreferences explicitly, which fixes the set of groups,
//     and the probe binaries pin tlsdemote256ecc=0, which fixes their order;
//  3. a golden test captures the ClientHello bytes and compares the
//     supported_groups and key_share lists with a reviewed table.
package tlsconfig

import (
	"crypto/tls"
	"fmt"
)

// Group code points (IANA TLS Supported Groups). The hybrid groups are named here
// because older Go releases do not export all of them.
const (
	X25519             tls.CurveID = 0x001D
	P256               tls.CurveID = 0x0017
	P384               tls.CurveID = 0x0018
	P521               tls.CurveID = 0x0019
	SecP256r1MLKEM768  tls.CurveID = 0x11EB
	X25519MLKEM768     tls.CurveID = 0x11EC
	SecP384r1MLKEM1024 tls.CurveID = 0x11ED
)

// GroupName returns the IANA name of a group code point.
func GroupName(id uint16) string {
	switch tls.CurveID(id) {
	case X25519:
		return "x25519"
	case P256:
		return "secp256r1"
	case P384:
		return "secp384r1"
	case P521:
		return "secp521r1"
	case SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case X25519MLKEM768:
		return "X25519MLKEM768"
	case SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	}
	if id&0x0F0F == 0x0A0A {
		return "GREASE"
	}
	return fmt.Sprintf("0x%04X", id)
}

// Probe is one pinned client configuration.
type Probe struct {
	Name        string
	Description string
	Curves      []tls.CurveID // the set of groups; Go ignores the order of this list
}

// The R0 probe configurations (Stage 0 plan, table of expected group lists).
var (
	P1a = Probe{"P1a", "browser-like (pinned)", []tls.CurveID{X25519MLKEM768, X25519, P256, P384}}
	P1b = Probe{"P1b", "CNSA-level", []tls.CurveID{SecP384r1MLKEM1024}}
	P1c = Probe{"P1c", "classical control", []tls.CurveID{X25519, P256, P384}}
)

// Probes lists the pinned configurations in report order.
var Probes = []Probe{P1a, P1b, P1c}

// ClientConfig returns the client configuration for a probe. Probes observe and
// record the chain; they never trust it. Chain classification is done by our own
// code against the Chrome Root Store snapshot, so certificate verification is off
// here by design and the served chain is captured through VerifyConnection.
func (p Probe) ClientConfig(serverName string) *tls.Config {
	return &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   append([]tls.CurveID(nil), p.Curves...),
		InsecureSkipVerify: true, // #nosec G402 -- observation only; chains are classified by our own code
		NextProtos:         []string{"h2", "http/1.1"},
	}
}

// ServerCurves is the set of groups our own public listeners offer (the
// responder now, the TLS front later): hybrid groups first by Go's built-in
// preference, then X25519 and the NIST curves. "Pass our own check."
var ServerCurves = []tls.CurveID{SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768, X25519, P384, P256}

// ServerConfig returns the TLS configuration for our own listeners.
func ServerConfig(getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: supportedOnly(ServerCurves),
		GetCertificate:   getCert,
		NextProtos:       []string{"h2", "http/1.1"},
	}
}

// supportedOnly drops groups the running Go release cannot negotiate, so the
// same code builds and serves on the local toolchain and the pinned one.
func supportedOnly(in []tls.CurveID) []tls.CurveID {
	var out []tls.CurveID
	for _, c := range in {
		if Supported(c) {
			out = append(out, c)
		}
	}
	return out
}
