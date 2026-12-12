// Package policy classifies a server's key-exchange policy from the P4 hellos
// and the classical-only control P1c.
package policy

import (
	"strconv"

	"github.com/paymanprime/rating_pqc/probe/hello"
)

// Version names the decision table; it is stored with every class.
const Version = "p4-1.0.0"

// Answer is the outcome of one hello.
type Answer struct {
	Kind  hello.Kind // ServerHello, HelloRetryRequest or Alert; 0 means no answer (timeout, reset, protocol error)
	Group hello.Group
	Alert byte
}

// Obs holds the answers P4 needs. Every hello offers TLS 1.3 only.
//
//	H1: groups {hybrid, X25519}, shares {hybrid, X25519}
//	H2: groups {X25519, hybrid}, shares {X25519, hybrid}
//	H3: groups {hybrid, X25519}, shares {X25519}
//	H4: groups {hybrid},         shares {}         (does the server support the hybrid at all?)
//	C:  groups {X25519, P-256, P-384}, share {X25519}  (P1c, the classical-only client)
type Obs struct{ H1, H2, H3, H4, C Answer }

type Class string

const (
	Required       Class = "pq-required"        // a classical-only client is refused
	RetriesForPQ   Class = "retries-for-hybrid" // spends a round trip to obtain the hybrid
	PrefersPQ      Class = "prefers-hybrid"     // picks the hybrid when shared, accepts X25519 otherwise
	ClientLed      Class = "client-led"         // follows the client's order
	ClassicalFirst Class = "classical-first"    // supports the hybrid, but gives a browser-like client X25519
	NoHybrid       Class = "no-hybrid"          // does not support the hybrid at all
	Inconclusive   Class = "inconclusive"
)

const hybrid = hello.X25519MLKEM768

func sh(a Answer, g hello.Group) bool  { return a.Kind == hello.KindServerHello && a.Group == g }
func hrr(a Answer, g hello.Group) bool { return a.Kind == hello.KindHelloRetryRequest && a.Group == g }
func classical(a Answer) bool {
	return a.Kind == hello.KindServerHello && (a.Group == hello.X25519 || a.Group == hello.P256 || a.Group == hello.P384)
}
func failure(a Answer) bool { return a.Kind == hello.KindAlert && a.Alert == 40 } // handshake_failure

// Classify applies the report's P4 decision table; the first match wins.
// The specific classes are mutually exclusive by construction; anything else is Inconclusive.
func Classify(o Obs) Class {
	switch {
	case sh(o.H1, hybrid) && sh(o.H2, hybrid) && failure(o.C):
		return Required
	case sh(o.H1, hybrid) && sh(o.H2, hybrid) && hrr(o.H3, hybrid) && classical(o.C):
		return RetriesForPQ
	case sh(o.H1, hybrid) && sh(o.H2, hybrid) && sh(o.H3, hello.X25519) && classical(o.C):
		return PrefersPQ
	case sh(o.H1, hybrid) && sh(o.H2, hello.X25519) && classical(o.C):
		return ClientLed
	case sh(o.H1, hello.X25519) && hrr(o.H4, hybrid):
		return ClassicalFirst
	case sh(o.H1, hello.X25519) && failure(o.H4):
		return NoHybrid
	}
	return Inconclusive
}

// String writes an answer as monitoring stores it and the configuration
// verifier compares it: "sh:GROUP", "hrr:GROUP", "alert:N" or "none".
func (a Answer) String() string {
	switch a.Kind {
	case hello.KindServerHello:
		return "sh:" + a.Group.String()
	case hello.KindHelloRetryRequest:
		return "hrr:" + a.Group.String()
	case hello.KindAlert:
		return "alert:" + strconv.Itoa(int(a.Alert))
	}
	return "none"
}
