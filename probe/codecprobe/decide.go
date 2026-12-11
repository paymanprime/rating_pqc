package codecprobe

import (
	"strings"

	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/policy"
)

// --- P4 ---

// AnswerOf turns a hello's observation into P4's answer. Anything but an
// accepted ServerHello, HelloRetryRequest or alert is "no answer".
func AnswerOf(o *Observation) policy.Answer {
	if o == nil || o.Outcome != Answer {
		return policy.Answer{}
	}
	switch o.Kind {
	case KindServerHello:
		return policy.Answer{Kind: hello.KindServerHello, Group: hello.Group(o.Group)}
	case KindRetry:
		return policy.Answer{Kind: hello.KindHelloRetryRequest, Group: hello.Group(o.Group)}
	case KindAlert:
		return policy.Answer{Kind: hello.KindAlert, Alert: byte(o.Alert)}
	}
	return policy.Answer{}
}

// P1 is what P4 and the drop test need from a Stage 1 probe (P1c).
type P1 struct {
	Outcome string // "ok", "tls_alert:N", or a failure outcome
	Group   uint16 // the negotiated group, when Outcome is "ok"
}

// ControlAnswer turns P1c into P4's control C: a completed handshake is a
// ServerHello for its group, an alert is an alert, anything else no answer.
func ControlAnswer(p P1) policy.Answer {
	if p.Outcome == "ok" {
		return policy.Answer{Kind: hello.KindServerHello, Group: hello.Group(p.Group)}
	}
	if d, ok := strings.CutPrefix(p.Outcome, "tls_alert:"); ok {
		n := 0
		for _, c := range d {
			if c < '0' || c > '9' {
				return policy.Answer{}
			}
			n = n*10 + int(c-'0')
		}
		if n <= 255 {
			return policy.Answer{Kind: hello.KindAlert, Alert: byte(n)}
		}
	}
	return policy.Answer{}
}

// ClassifyP4 applies the decision table. byName holds the hellos sent.
func ClassifyP4(byName map[string]*Observation, c P1) policy.Class {
	if byName[H1] == nil || byName[H2] == nil || byName[H3] == nil || byName[H4] == nil {
		return policy.Inconclusive
	}
	return policy.Classify(policy.Obs{
		H1: AnswerOf(byName[H1]), H2: AnswerOf(byName[H2]), H3: AnswerOf(byName[H3]), H4: AnswerOf(byName[H4]),
		C: ControlAnswer(c),
	})
}

// --- P6, the drop test ---

// Status of one hello in the drop test.
type Status int

const (
	Unknown  Status = iota // not sent, or the connection itself failed
	Answered               // any answer, an alert included
	LostIt                 // a timeout, a reset, or a close without an answer
)

// StatusOf reads a codec hello.
func StatusOf(o *Observation) Status {
	switch {
	case o == nil:
		return Unknown
	case o.Answered():
		return Answered
	case o.Outcome == Lost:
		return LostIt
	}
	return Unknown
}

// StatusOfP1 reads P1c as the drop test's small classical hello S-C.
func StatusOfP1(p P1) Status {
	switch {
	case p.Outcome == "ok", strings.HasPrefix(p.Outcome, "tls_alert:"), p.Outcome == "protocol_error":
		return Answered
	case p.Outcome == "reset", p.Outcome == "handshake_timeout":
		return LostIt
	}
	return Unknown
}

// DropFinding is the drop test's diagnosis from one region.
type DropFinding string

const (
	DropNone         DropFinding = "none"
	DropSplit        DropFinding = "split"        // SPLIT: large hellos lost, whatever their content
	DropPQLost       DropFinding = "pq_lost"      // PQLOST: only the large hybrid hello lost
	DropInconsistent DropFinding = "inconsistent" // large classical lost, large hybrid answered
	DropNotMeasured  DropFinding = "not_measured" // S-C not answered, or a hello not measured
	DropInconclusive DropFinding = "inconclusive" // the two regions did not agree on a loss
)

// Drop applies the plan's table to S-C, L-C and L-H from one region.
func Drop(sc, lc, lh Status) DropFinding {
	if sc != Answered || lc == Unknown || lh == Unknown {
		return DropNotMeasured
	}
	switch {
	case lc == Answered && lh == Answered:
		return DropNone
	case lc == LostIt && lh == LostIt:
		return DropSplit
	case lc == Answered && lh == LostIt:
		return DropPQLost
	}
	return DropInconsistent // L-C lost, L-H answered
}

// NeedsSecondRegion reports whether a first-region diagnosis must be repeated
// from the other region before it counts.
func NeedsSecondRegion(d DropFinding) bool {
	return d == DropSplit || d == DropPQLost || d == DropInconsistent
}

// CombineRegions gives the finding once the second region has run. A loss
// counts only if the second region sees the same pattern; one that does not
// repeat is treated as transient, and "inconsistent" that persists is
// inconclusive. Only DropSplit and DropPQLost are reported.
func CombineRegions(first, second DropFinding) DropFinding {
	if !NeedsSecondRegion(first) {
		return first
	}
	switch {
	case second == first && first != DropInconsistent:
		return first
	case second == DropNone:
		return DropNone
	}
	return DropInconclusive
}

// --- P6, the draft hybrid and TLS 1.2 ---

// DraftAccepted reports whether a ServerHello selected X25519Kyber768Draft00.
func DraftAccepted(o *Observation) bool {
	return o != nil && o.Outcome == Answer && o.Kind == KindServerHello && o.Group == uint16(hello.X25519Kyber768D00)
}

// T12Result is what the TLS 1.2-only hello shows.
type T12Result struct {
	Served    bool `json:"served"`     // a TLS 1.2 ServerHello came back
	AlsoTLS13 bool `json:"also_tls13"` // its random carries the TLS 1.3 downgrade sentinel
}

// ReadT12 reads the TLS 1.2-only hello.
func ReadT12(o *Observation) T12Result {
	if o == nil || o.Outcome != Answer || o.Kind != KindServerHello || o.Version != hello.VersionTLS12 {
		return T12Result{}
	}
	return T12Result{Served: true, AlsoTLS13: o.Downgrade}
}

// --- P2 ---

// Support is P2's inference for one group.
type Support string

const (
	Supported      Support = "supported"
	NotSupported   Support = "not_supported"
	TLS13NotUsed   Support = "tls13_not_used" // TLS 1.2 chosen for this offer; P6 covers TLS 1.2
	SupportNeeded  Support = "ambiguous"      // retry with a real share
	SupportRetry   Support = "unknown_retry"  // lost: retry once from the other region
	SupportUnknown Support = "unknown"
)

// InferFirst applies the plan's rules to the empty-share hello for g.
func InferFirst(g hello.Group, o *Observation) Support {
	if o == nil {
		return SupportUnknown
	}
	switch {
	case o.Outcome == Lost:
		return SupportRetry
	case o.Outcome == ProtocolError:
		return ambiguous(g)
	case o.Outcome != Answer:
		return SupportUnknown
	case o.Kind == KindRetry && o.Group == uint16(g):
		return Supported
	case o.Kind == KindServerHello && o.Version == hello.VersionTLS12:
		return TLS13NotUsed
	case o.Kind == KindAlert && o.Alert == 40:
		return NotSupported
	case o.Kind == KindAlert && (o.Alert == 47 || o.Alert == 50 || o.Alert == 109):
		return ambiguous(g)
	}
	return SupportUnknown
}

func ambiguous(g hello.Group) Support {
	if canShare(g) {
		return SupportNeeded
	}
	return SupportUnknown // no real-share retry for the finite-field groups
}

// InferRetry applies the rules to the retry with a real share.
func InferRetry(g hello.Group, o *Observation) Support {
	switch {
	case o == nil:
		return SupportUnknown
	case o.Outcome == Answer && o.Kind == KindServerHello && o.Group == uint16(g):
		return Supported
	case o.Outcome == Answer && o.Kind == KindAlert && o.Alert == 40:
		return NotSupported
	}
	return SupportUnknown
}

// GroupSupport is P2's result for one group.
type GroupSupport struct {
	Group   uint16  `json:"group"`
	Support Support `json:"support"`
}

// CombineP2Regions merges a group's result with the other region's, used
// only when the first was lost (SupportRetry).
func CombineP2Regions(first, second Support) Support {
	if first != SupportRetry {
		return first
	}
	if second == SupportRetry {
		return SupportUnknown
	}
	return second
}
