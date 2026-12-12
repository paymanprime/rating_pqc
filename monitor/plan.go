package monitor

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/monitor/sched"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Job kinds the worker runs (jobq).
const (
	KindPlan          = "monitor_plan"     // daily: sync targets, write tomorrow's jobs (and today's, if missing)
	KindDispatch      = "monitor_dispatch" // every minute: send what is due
	KindIngest        = "monitor_ingest"   // one per result object
	KindRescoreTarget = "rescore_target"   // a confirmed change: re-score every rating the target feeds
)

// classProbe is the probe whose observations set a target's state.
var classProbe = map[string]string{
	probemsg.ProtoTLS: "P1a", probemsg.ProtoSMTP: probemsg.ProbeMX, probemsg.ProtoSSH: probemsg.ProbeSSH,
	probemsg.ProtoDNSSEC: probemsg.ProbeDNSKEY, probemsg.ProtoOIDC: probemsg.ProbeOIDC,
}

func service(ctx context.Context, db *sql.DB, f func(*sql.Tx) error) error {
	return tenancy.Tx(ctx, db, tenancy.ServicePrincipal, f)
}

func hash(parts ...string) uint64 {
	s := sha256.New()
	for _, p := range parts {
		s.Write([]byte(p))
		s.Write([]byte{0})
	}
	return binary.BigEndian.Uint64(s.Sum(nil))
}

// PlanTarget is a target's jobs for one UTC day. TLS, SSH and mail follow
// sched.Plan (Table "Planned connections"); a DNSSEC or identity-provider
// target gets one job a day from a rotating region at a hashed time: they
// are not connections to a supplier's TLS endpoint and fall outside its cap.
func PlanTarget(id int64, protocol string, day time.Time) []sched.Job {
	sid := fmt.Sprint(id)
	switch protocol {
	case probemsg.ProtoTLS:
		return sched.Plan(sched.Endpoint{ID: sid, Kind: sched.TLS}, day)
	case probemsg.ProtoSSH:
		return sched.Plan(sched.Endpoint{ID: sid, Kind: sched.SSH}, day)
	case probemsg.ProtoSMTP:
		return sched.Plan(sched.Endpoint{ID: sid, Kind: sched.Mail}, day)
	case probemsg.ProtoDNSSEC, probemsg.ProtoOIDC:
		d := day.UTC().Truncate(24 * time.Hour)
		h := hash(sid, protocol, d.Format("2006-01-02"))
		return []sched.Job{{Endpoint: sid, Probe: classProbe[protocol], Region: sched.Regions[h%uint64(len(sched.Regions))],
			At: d.Add(time.Duration(h%86000) * time.Second), Conns: 0}}
	}
	return nil
}

// Planner writes each day's jobs.
type Planner struct {
	DB  *sql.DB
	Now func() time.Time
}

// PlanDay syncs the wanted targets and writes the day's jobs. Writing the
// same day twice changes nothing: the plan is a pure function of target and
// day, and the table's key refuses duplicates. It also purges jobs older
// than two weeks.
func (p *Planner) PlanDay(ctx context.Context, day time.Time) (int, error) {
	day = day.UTC().Truncate(24 * time.Hour)
	var written int
	err := service(ctx, p.DB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pqr.monitor_sync()`); err != nil {
			return err
		}
		// Wanted at the sync just run, or within two days (a target briefly
		// unwanted, say while an endpoint is re-declared, keeps its plan).
		rs, err := tx.QueryContext(ctx, `SELECT id, protocol FROM pqr.target WHERE last_wanted > now() - interval '2 days' ORDER BY id`)
		if err != nil {
			return err
		}
		var tids, conns []int64
		var probes, regions, args []string
		var ats []string
		type tp struct {
			id    int64
			proto string
		}
		var targets []tp
		for rs.Next() {
			var x tp
			if err := rs.Scan(&x.id, &x.proto); err != nil {
				rs.Close()
				return err
			}
			targets = append(targets, x)
		}
		rs.Close()
		for _, t := range targets {
			for _, j := range PlanTarget(t.id, t.proto, day) {
				tids, probes, regions, args, ats, conns = append(tids, t.id), append(probes, j.Probe), append(regions, j.Region),
					append(args, j.Arg), append(ats, j.At.UTC().Format(time.RFC3339Nano)), append(conns, int64(j.Conns))
			}
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO pqr.mon_job (target_id, day, probe, region, arg, at, conns)
			SELECT t, $2::date, p, r, a, at, c FROM unnest($1::bigint[], $3::text[], $4::text[], $5::text[], $6::timestamptz[], $7::int[]) AS x(t, p, r, a, at, c)
			ON CONFLICT DO NOTHING`, pq.Array(tids), day, pq.Array(probes), pq.Array(regions), pq.Array(args), pq.Array(ats), pq.Array(conns))
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		written = int(n)
		// Observations outlive their jobs (job_id becomes NULL).
		_, err = tx.ExecContext(ctx, `DELETE FROM pqr.mon_job WHERE day < $1::date - 14`, day)
		return err
	})
	return written, err
}
