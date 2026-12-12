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
	for _, g := range P2Groups {
		if ctx.Err() != nil {
			break
		}
		o, s, ok := r.RunP2Group(ctx, t, g, acquire)
		obs = append(obs, o...)
		if !ok {
			break
		}
		res = append(res, s)
	}
	return obs, res
}

// RunP2Group enumerates one group: at most two connections. Monitoring
// spreads the twelve groups over a week, one or two a day (Stage 3). ok is
// false when the limiter refused the first connection.
func (r *Runner) RunP2Group(ctx context.Context, t tlsprobe.Target, g hello.Group, acquire Acquire) (obs []Observation, s GroupSupport, ok bool) {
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
	first, ok := send(P2Name(g, false))
	if !ok {
		return nil, GroupSupport{}, false
	}
	sup := InferFirst(g, first)
	if sup == SupportNeeded {
		if second, ok := send(P2Name(g, true)); ok {
			sup = InferRetry(g, second)
		}
	}
	return obs, GroupSupport{Group: uint16(g), Support: sup}, true
}

// GroupByName finds a P2 group by its name (hello.Group's String).
func GroupByName(name string) (hello.Group, bool) {
	for _, g := range P2Groups {
		if g.String() == name {
			return g, true
		}
	}
	return 0, false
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
