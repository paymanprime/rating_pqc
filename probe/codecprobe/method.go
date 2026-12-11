package codecprobe

import (
	"strings"

	"github.com/paymanprime/rating_pqc/probe/hello"
)

// MethodHello describes one of the free check's codec hellos for the method
// page, so operators can recognise it in their logs (Stage 2 plan, "Probing
// notice"). Sizes are computed from the codec, never typed in.
type MethodHello struct {
	Name    string
	Purpose string
	Groups  string // offered, in order
	Shares  string // key shares sent, in order
	Fixed   int    // the record's size if padded, else 0
	Base    int    // otherwise the size is Base plus the host name's length
}

var purposes = map[string]string{
	H1:    "a browser-like offer, padded: also the drop test's large hybrid hello",
	H2:    "does the client's order decide?",
	H3:    "will the server ask for the hybrid by retry?",
	H4:    "does the server support the hybrid at all?",
	LC:    "the drop test's large classical hello: the classical control's offer, padded",
	Draft: "does the server still accept the obsolete draft hybrid?",
}

// MethodHellos lists the free check's codec hellos.
func MethodHellos() []MethodHello {
	var out []MethodHello
	for _, n := range Hellos([]string{JobP4, JobDrop, JobDraft}) {
		s, err := Spec(n, "a")
		if err != nil {
			continue
		}
		h, err := hello.Build(s)
		if err != nil {
			continue
		}
		m := MethodHello{Name: n, Purpose: purposes[n], Groups: names(s.Groups), Shares: names(s.Shares)}
		if s.PadTo > 0 {
			m.Fixed = len(h.Record)
		} else {
			m.Base = len(h.Record) - 1
		}
		out = append(out, m)
	}
	return out
}

func names(gs []hello.Group) string {
	if len(gs) == 0 {
		return "none"
	}
	var ss []string
	for _, g := range gs {
		ss = append(ss, g.String())
	}
	return strings.Join(ss, ", ")
}
