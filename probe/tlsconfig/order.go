package tlsconfig

import (
	"context"
	"fmt"
	"slices"
)

// CheckOrder captures each probe's ClientHello in this process and reports an
// error if its supported_groups list is not the probe's declared order, less
// any group the running release cannot offer. Go ignores the order of
// CurvePreferences; the Curves lists are written in Go's own order without the
// 1.27 demotion, which is what the reviewed golden table records. On Go 1.27 it fails in a binary
// built without the //go:debug tlsdemote256ecc=0 line, which moves P-384 ahead
// of X25519 and P-256. The prober refuses to start when it fails, so a binary
// that would send unreviewed hellos never probes anyone.
func CheckOrder(ctx context.Context) error {
	for _, p := range Probes {
		want := supportedOnly(p.Curves)
		if len(want) == 0 {
			continue // this release cannot offer the probe at all (P1b before Go 1.26)
		}
		h, err := Capture(ctx, p.ClientConfig("order.invalid"))
		if err != nil {
			return fmt.Errorf("tlsconfig: capturing %s: %w", p.Name, err)
		}
		w := make([]uint16, len(want))
		for i, c := range want {
			w[i] = uint16(c)
		}
		if !slices.Equal(h.SupportedGroups, w) {
			return fmt.Errorf("tlsconfig: %s sends supported_groups %s, declared %s: is the //go:debug tlsdemote256ecc=0 line missing from this binary?",
				p.Name, groupList(h.SupportedGroups), groupList(w))
		}
	}
	return nil
}

func groupList(gs []uint16) string {
	s := "["
	for i, g := range gs {
		if i > 0 {
			s += " "
		}
		s += GroupName(g)
	}
	return s + "]"
}
