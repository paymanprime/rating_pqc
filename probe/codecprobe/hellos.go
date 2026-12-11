// Package codecprobe runs the Stage 2 probes that need control of every byte
// of a ClientHello: P4 (the server's key-exchange policy), P6 (fragile paths:
// the drop test, the obsolete draft hybrid, TLS 1.2 only) and P2 (which groups
// the server supports). Each probe sends one hello built by the hello codec,
// reads the server's first answer and closes the connection. It never
// completes a handshake and never sends application data.
package codecprobe

import (
	"fmt"
	"strings"

	"github.com/paymanprime/rating_pqc/probe/hello"
)

// Names of the probes a job may list (Stage 2 plan, Appendix "Probe job").
const (
	JobP4    = "P4"       // H1 to H4; C is the job's P1c
	JobDrop  = "P6-drop"  // L-C; S-C is P1c and L-H is H1
	JobDraft = "P6-draft" // the obsolete draft hybrid only
	JobT12   = "P6-t12"   // TLS 1.2 only
	JobP2    = "P2"       // group enumeration, up to 22 connections
)

// Names of the hellos, as recorded in each observation.
const (
	H1    = "P4-H1"    // groups {hybrid, X25519}, shares {hybrid, X25519}, padded to 2,048: also L-H
	H2    = "P4-H2"    // groups {X25519, hybrid}, shares {X25519, hybrid}
	H3    = "P4-H3"    // groups {hybrid, X25519}, shares {X25519}
	H4    = "P4-H4"    // groups {hybrid}, no shares
	LC    = "P6-LC"    // P1c's offer padded to 2,048 bytes
	Draft = "P6-draft" // X25519Kyber768Draft00 with a share
	T12   = "P6-t12"   // TLS 1.2 only
)

// PadTo is the size of the drop test's large hellos (RFC 7685 padding): more
// than one 1,460-byte TCP segment whatever the content.
const PadTo = 2048

var (
	hybrid    = hello.X25519MLKEM768
	alpn      = []string{"h2", "http/1.1"}
	classical = []hello.Group{hello.X25519, hello.P256, hello.P384} // P1c's groups
)

func tls13(groups, shares []hello.Group, pad int) hello.Spec {
	return hello.Spec{Versions: []uint16{hello.VersionTLS13}, Groups: groups, Shares: shares, ALPN: alpn, PadTo: pad}
}

// Spec returns the hello a named probe sends to sni.
func Spec(name, sni string) (hello.Spec, error) {
	var s hello.Spec
	switch name {
	case H1:
		s = tls13([]hello.Group{hybrid, hello.X25519}, []hello.Group{hybrid, hello.X25519}, PadTo)
	case H2:
		s = tls13([]hello.Group{hello.X25519, hybrid}, []hello.Group{hello.X25519, hybrid}, 0)
	case H3:
		s = tls13([]hello.Group{hybrid, hello.X25519}, []hello.Group{hello.X25519}, 0)
	case H4:
		s = tls13([]hello.Group{hybrid}, nil, 0)
	case LC: // P1c offers TLS 1.3 and 1.2, X25519, P-256 and P-384, with an X25519 share
		s = hello.Spec{Versions: []uint16{hello.VersionTLS13, hello.VersionTLS12}, Groups: classical,
			Shares: []hello.Group{hello.X25519}, ALPN: alpn, PadTo: PadTo}
	case Draft:
		s = tls13([]hello.Group{hello.X25519Kyber768D00}, []hello.Group{hello.X25519Kyber768D00}, 0)
	case T12:
		s = hello.Spec{Versions: []uint16{hello.VersionTLS12}, Groups: classical, ALPN: alpn}
	default:
		g, share, ok := parseP2Name(name)
		if !ok {
			return hello.Spec{}, fmt.Errorf("codecprobe: unknown hello %q", name)
		}
		var shares []hello.Group
		if share {
			shares = []hello.Group{g}
		}
		s = tls13([]hello.Group{g}, shares, 0)
	}
	s.ServerName = sni
	return s, nil
}

// Hellos expands a job's probe list into the hellos to send, in order, once
// each. P2 is adaptive and not expanded here (see RunP2).
func Hellos(jobProbes []string) []string {
	var out []string
	add := func(names ...string) {
		for _, n := range names {
			dup := false
			for _, x := range out {
				dup = dup || x == n
			}
			if !dup {
				out = append(out, n)
			}
		}
	}
	for _, p := range jobProbes {
		switch p {
		case JobP4:
			add(H1, H2, H3, H4)
		case JobDrop:
			add(LC, H1) // L-H is H1
		case JobDraft:
			add(Draft)
		case JobT12:
			add(T12)
		}
	}
	return out
}

// Known reports whether a job probe name is one this version runs.
func Known(p string) bool {
	switch p {
	case JobP4, JobDrop, JobDraft, JobT12, JobP2:
		return true
	}
	return false
}

// P2Groups are enumerated in this order (Stage 2 plan, Table "Groups").
var P2Groups = []hello.Group{
	hello.X25519MLKEM768, hello.SecP256r1MLKEM768, hello.SecP384r1MLKEM1024, hello.MLKEM768, hello.MLKEM1024,
	hello.X25519, hello.P256, hello.P384, hello.P521, hello.FFDHE2048, hello.FFDHE3072, hello.X25519Kyber768D00,
}

// P2Name names P2's hello for g: the empty-share hello, or the retry with a real share.
func P2Name(g hello.Group, share bool) string {
	n := fmt.Sprintf("P2-%04X", uint16(g))
	if share {
		n += "-share"
	}
	return n
}

func parseP2Name(name string) (hello.Group, bool, bool) {
	rest, ok := strings.CutPrefix(name, "P2-")
	if !ok {
		return 0, false, false
	}
	share := strings.HasSuffix(rest, "-share")
	rest = strings.TrimSuffix(rest, "-share")
	var v uint16
	if _, err := fmt.Sscanf(rest, "%04X", &v); err != nil || len(rest) != 4 {
		return 0, false, false
	}
	for _, g := range P2Groups {
		if uint16(g) == v {
			if share && !canShare(g) {
				return 0, false, false
			}
			return g, share, true
		}
	}
	return 0, false, false
}

// canShare reports whether the codec generates a real share for g: every
// group except the finite-field ones, which P2 reaches only by retry.
func canShare(g hello.Group) bool { return g != hello.FFDHE2048 && g != hello.FFDHE3072 }
