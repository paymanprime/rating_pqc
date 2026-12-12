package monitor

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/probe/probemsg"
)

// Dispatcher sends due jobs to their regions' queues. Planning keeps each
// endpoint under its daily cap; dispatch enforces the rates, because many
// endpoints share an address and thousands share a CDN address: a group
// takes one token from each of its buckets in the database, which every
// worker in every region shares, or waits.
type Dispatcher struct {
	DB      *sql.DB
	Send    func(ctx context.Context, region string, g probemsg.Group) error
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	CDN     func(netip.Addr) bool // nil: no CDN ranges known
	// The discovery guard: an opted-out name or address is never sent.
	CheckName func(string) error
	CheckAddr func(netip.Addr) error
	Now       func() time.Time
	Batch     int // jobs looked at per run; default 500
}

func (d *Dispatcher) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

type due struct {
	id                 int64
	target             int64
	probe, region, arg string
	reprobe            bool
	host, protocol     string
	port               int
	path, entity       string
}

// Stats counts one run's outcome.
type Stats struct {
	Sent, Waiting, Skipped, Unresolved, Expired, SendFailed int
	LastSendError                                           error
}

// sendError is a queue's refusal: that group's transaction is rolled back
// (its tokens and jobs return) and the run goes on.
type sendError struct{ err error }

func (e sendError) Error() string { return "monitor: send: " + e.err.Error() }
func (e sendError) Unwrap() error { return e.err }

// Run sends what is due now.
func (d *Dispatcher) Run(ctx context.Context) (Stats, error) {
	var st Stats
	now := d.now()
	n := d.Batch
	if n == 0 {
		n = 500
	}
	var jobs []due
	err := service(ctx, d.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE pqr.mon_job SET state = 'expired'
			WHERE (state = 'planned' AND at < $1::timestamptz - interval '2 hours') OR (state = 'sent' AND sent_at < $1::timestamptz - interval '2 hours')`, now)
		if err != nil {
			return err
		}
		e, _ := res.RowsAffected()
		st.Expired = int(e)
		rs, err := tx.QueryContext(ctx, `SELECT j.id, j.target_id, j.probe, j.region, j.arg, j.reprobe, t.host, t.port, t.protocol, t.path, t.entity
			FROM pqr.mon_job j JOIN pqr.target t ON t.id = j.target_id
			WHERE j.state = 'planned' AND j.at <= $1 ORDER BY j.at, j.id LIMIT $2`, now, n)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var j due
			if err := rs.Scan(&j.id, &j.target, &j.probe, &j.region, &j.arg, &j.reprobe, &j.host, &j.port, &j.protocol, &j.path, &j.entity); err != nil {
				return err
			}
			jobs = append(jobs, j)
		}
		return rs.Err()
	})
	if err != nil {
		return st, err
	}
	// One group per target and region: one message, one set of tokens.
	type key struct {
		target int64
		region string
	}
	groups := map[key][]due{}
	var order []key
	for _, j := range jobs {
		k := key{j.target, j.region}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], j)
	}
	addrs := map[string][]netip.Addr{}
	for _, k := range order {
		js := groups[k]
		if len(js) > probemsg.MaxMonJobs {
			js = js[:probemsg.MaxMonJobs]
		}
		out, err := d.dispatch(ctx, js, addrs, now)
		var se sendError
		if errors.As(err, &se) {
			st.SendFailed++
			st.LastSendError = se.err
			continue
		}
		if err != nil {
			return st, err
		}
		switch out {
		case "sent":
			st.Sent++
		case "wait":
			st.Waiting++
		case "skipped":
			st.Skipped++
		case "unresolved":
			st.Unresolved++
		}
	}
	return st, nil
}

func (d *Dispatcher) dispatch(ctx context.Context, js []due, cache map[string][]netip.Addr, now time.Time) (string, error) {
	first := js[0]
	ids := make([]int64, len(js))
	for i, j := range js {
		ids[i] = j.id
	}
	m := &probemsg.MonTarget{TargetID: first.target, Protocol: first.protocol, Host: first.host, Path: first.path, Entity: first.entity}
	if first.protocol != probemsg.ProtoDNSSEC {
		m.Port = first.port
	}
	var addr netip.Addr
	if d.CheckName != nil {
		if err := d.CheckName(first.host); err != nil {
			return "skipped", d.mark(ctx, ids, "skipped")
		}
	}
	if needsAddr(first.protocol) {
		as, ok := cache[first.host]
		if !ok {
			all, err := d.Resolve(ctx, first.host)
			for _, a := range all {
				if a.Is4() {
					as = append(as, a.Unmap())
				}
			}
			if err != nil {
				as = nil
			}
			sort.Slice(as, func(i, j int) bool { return as[i].Less(as[j]) })
			cache[first.host] = as
		}
		if len(as) == 0 {
			return "unresolved", d.unresolved(ctx, js, now)
		}
		// Each region keeps to one address a day, so its results compare.
		addr = as[hash(fmt.Sprint(first.target), first.region, now.UTC().Format("2006-01-02"))%uint64(len(as))]
		if d.CheckAddr != nil {
			if err := d.CheckAddr(addr); err != nil {
				return "skipped", d.mark(ctx, ids, "skipped")
			}
		}
		m.Addr = addr.String()
		m.CDN = d.CDN != nil && d.CDN(addr)
	}
	for _, j := range js {
		m.Jobs = append(m.Jobs, probemsg.MonJob{ID: j.id, Probe: j.probe, Arg: j.arg, Reprobe: j.reprobe})
	}
	out := "sent"
	err := service(ctx, d.DB, func(tx *sql.Tx) error {
		var locked []int64
		rs, err := tx.QueryContext(ctx, `SELECT id FROM pqr.mon_job WHERE id = ANY($1) AND state = 'planned' ORDER BY id FOR UPDATE SKIP LOCKED`, pq.Array(ids))
		if err != nil {
			return err
		}
		for rs.Next() {
			var id int64
			if err := rs.Scan(&id); err != nil {
				rs.Close()
				return err
			}
			locked = append(locked, id)
		}
		rs.Close()
		if len(locked) != len(ids) {
			out = "skipped" // another worker has them
			return nil
		}
		if m.Protocol == probemsg.ProtoOIDC || m.Protocol == probemsg.ProtoSAML {
			if m.Domains, err = targetDomains(ctx, tx, m.TargetID); err != nil {
				return err
			}
		}
		if bs := buckets(m, addr); len(bs) > 0 {
			wait, _, err := Take(ctx, tx, bs)
			if err != nil {
				return err
			}
			if wait > 0 {
				out = "wait"
				_, err := tx.ExecContext(ctx, `UPDATE pqr.mon_job SET at = $2 WHERE id = ANY($1)`, pq.Array(ids), now.Add(wait))
				return err
			}
		}
		g := probemsg.Group{V: probemsg.Version3, Kind: probemsg.KindMonitor, CheckID: probemsg.MonitorID, GroupID: ids[0], Attempt: 1,
			Region: first.region, Deadline: now.Add(30 * time.Minute), Mon: m}
		if err := g.Validate(); err != nil {
			out = "skipped"
			_, err2 := tx.ExecContext(ctx, `UPDATE pqr.mon_job SET state = 'skipped' WHERE id = ANY($1)`, pq.Array(ids))
			return errors.Join(fmt.Errorf("monitor: invalid group for target %d: %w", m.TargetID, err), err2)
		}
		// The tokens are taken and the jobs marked in the same transaction as
		// the send: a failed send returns both.
		if _, err := tx.ExecContext(ctx, `UPDATE pqr.mon_job SET state = 'sent', sent_at = $2, result_key = $3 WHERE id = ANY($1)`,
			pq.Array(ids), now, probemsg.ResultKeyFor(g, g.Region)); err != nil {
			return err
		}
		if err := d.Send(ctx, first.region, g); err != nil {
			return sendError{err}
		}
		return nil
	})
	return out, err
}

func needsAddr(protocol string) bool {
	return protocol == probemsg.ProtoTLS || protocol == probemsg.ProtoSSH || protocol == probemsg.ProtoSMTP
}

// buckets: the virtual host, the address and, for a CDN's address, the CDN
// bucket. An identity provider's fetches count against its virtual host by
// name; a DNSSEC lookup goes to our own resolver and takes none.
func buckets(m *probemsg.MonTarget, addr netip.Addr) []Bucket {
	switch {
	case m.Protocol == probemsg.ProtoDNSSEC:
		return nil
	case m.Protocol == probemsg.ProtoOIDC, m.Protocol == probemsg.ProtoSAML:
		return []Bucket{VHost("name", m.Port, m.Host)}
	}
	bs := []Bucket{VHost(addr.String(), m.Port, m.Host), Addr(addr.String())}
	if m.CDN {
		bs = append(bs, CDNAddr(addr.String()))
	}
	return bs
}

func (d *Dispatcher) mark(ctx context.Context, ids []int64, state string) error {
	return service(ctx, d.DB, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE pqr.mon_job SET state = $2 WHERE id = ANY($1) AND state = 'planned'`, pq.Array(ids), state)
		return err
	})
}

// unresolved records that the name did not resolve: an observation like any
// other, so a host that has gone counts as unreachable in the majority.
func (d *Dispatcher) unresolved(ctx context.Context, js []due, now time.Time) error {
	return service(ctx, d.DB, func(tx *sql.Tx) error {
		touched := false
		for _, j := range js {
			res, err := tx.ExecContext(ctx, `UPDATE pqr.mon_job SET state = 'done', done_at = $2 WHERE id = $1 AND state = 'planned'`, j.id, now)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				continue
			}
			o := Obs{Summary: "the name did not resolve"}
			if classProbe[j.protocol] == j.probe {
				o.Class = "failed:unreachable"
			}
			if err := insertObs(ctx, tx, j.target, j.id, j.region, j.probe, now, "dns_failed", o); err != nil {
				return err
			}
			touched = true
		}
		if !touched {
			return nil
		}
		return Recompute(ctx, tx, js[0].target, now)
	})
}

func targetDomains(ctx context.Context, tx *sql.Tx, target int64) ([]string, error) {
	rs, err := tx.QueryContext(ctx, `SELECT DISTINCT domain FROM pqr.target_suppliers($1) ORDER BY domain`, target)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []string
	for rs.Next() {
		var d string
		if err := rs.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rs.Err()
}
