package codecprobe

import (
	"context"

	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

// Acquire takes the rate limiter's grant for one connection; the returned
// function releases it. A nil Acquire means no limiter (tests and the lab).
type Acquire func(ctx context.Context) (release func(), err error)

// RunP2 enumerates P2Groups: one empty-share hello per group, and one retry
// with a real share when the first answer is ambiguous. At most 22
// connections. A group whose hello was lost is marked SupportRetry, for the
// caller to repeat from the other region.
func (r *Runner) RunP2(ctx context.Context, t tlsprobe.Target, acquire Acquire) ([]Observation, []GroupSupport) {
	var obs []Observation
	var res []GroupSupport
	send := func(name string) (*Observation, bool) {
		if acquire != nil {
			release, err := acquire(ctx)
			if err != nil {
				return nil, false
			}
			defer release()
		}
		o := r.Run(ctx, name, t)
		obs = append(obs, o)
		return &obs[len(obs)-1], true
	}
	for _, g := range P2Groups {
		if ctx.Err() != nil {
			break
		}
		first, ok := send(P2Name(g, false))
		if !ok {
			break
		}
		s := InferFirst(g, first)
		if s == SupportNeeded {
			second, ok := send(P2Name(g, true))
			if !ok {
				break
			}
			s = InferRetry(g, second)
		}
		res = append(res, GroupSupport{Group: uint16(g), Support: s})
	}
	return obs, res
}

// SupportedGroups lists the groups P2 found supported, in P2Groups order.
func SupportedGroups(res []GroupSupport) []hello.Group {
	var out []hello.Group
	for _, r := range res {
		if r.Support == Supported {
			out = append(out, hello.Group(r.Group))
		}
	}
	return out
}
