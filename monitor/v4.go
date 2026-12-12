package monitor

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/monitor/sched"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
)

// V4 (Stage 3 plan, "V4: stability"): a fixed set of endpoints probed with
// the daily set from all three regions three times a day for seven days.
const (
	V4RoundLength = 8 * time.Hour
	V4Rounds      = 21
)

// V4Jobs is one target's jobs in round r (1-based) of a run starting at
// start: the class probe from every region and, for TLS, P1b and P1c from
// one region in turn. They start at a time hashed from the target and round,
// ten minutes apart, and end inside the round.
func V4Jobs(id int64, protocol string, round int, start time.Time) []sched.Job {
	probe, ok := classProbe[protocol]
	if !ok || protocol == probemsg.ProtoDNSSEC || protocol == probemsg.ProtoOIDC {
		return nil // not connections to a supplier's endpoint, and not scored for stability
	}
	sid := fmt.Sprint(id)
	var js []sched.Job
	for _, r := range sched.Regions {
		js = append(js, sched.Job{Endpoint: sid, Probe: probe, Region: r, Conns: 1})
	}
	if protocol == probemsg.ProtoTLS {
		r := sched.Regions[(round-1)%len(sched.Regions)]
		js = append(js, sched.Job{Endpoint: sid, Probe: "P1b", Region: r, Conns: 1}, sched.Job{Endpoint: sid, Probe: "P1c", Region: r, Conns: 1})
	}
	base := start.UTC().Add(time.Duration(round-1) * V4RoundLength)
	room := int(V4RoundLength/time.Second) - sched.Spacing*(len(js)+1)
	t0 := int(hash(sid, "v4", fmt.Sprint(round)) % uint64(room))
	for i := range js {
		js[i].At = base.Add(time.Duration(t0+i*sched.Spacing) * time.Second)
	}
	return js
}

// ScheduleV4 writes the rounds' jobs for the targets and drops the daily
// plan's jobs of the same probes on those days, already written. It returns
// the number of jobs written. tx acts as the service principal.
func ScheduleV4(ctx context.Context, tx *sql.Tx, targets []int64, start time.Time, rounds int) (int, error) {
	var tids, conns, rnds []int64
	var probes, regions, days, ats []string
	for _, t := range targets {
		var protocol string
		if err := tx.QueryRowContext(ctx, `SELECT protocol FROM pqr.target WHERE id = $1`, t).Scan(&protocol); err != nil {
			return 0, fmt.Errorf("monitor: target %d: %w", t, err)
		}
		for r := 1; r <= rounds; r++ {
			for _, j := range V4Jobs(t, protocol, r, start) {
				tids, probes, regions, conns, rnds = append(tids, t), append(probes, j.Probe), append(regions, j.Region), append(conns, int64(j.Conns)), append(rnds, int64(r))
				days, ats = append(days, j.At.UTC().Format("2006-01-02")), append(ats, j.At.UTC().Format(time.RFC3339Nano))
			}
		}
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO pqr.mon_job (target_id, day, probe, region, at, conns, v4_round)
		SELECT t, d::date, p, r, at, c, n FROM unnest($1::bigint[], $2::text[], $3::text[], $4::text[], $5::timestamptz[], $6::int[], $7::int[])
		AS x(t, d, p, r, at, c, n) ON CONFLICT DO NOTHING`,
		pq.Array(tids), pq.Array(days), pq.Array(probes), pq.Array(regions), pq.Array(ats), pq.Array(conns), pq.Array(rnds))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	_, err = tx.ExecContext(ctx, `DELETE FROM pqr.mon_job j WHERE j.target_id = ANY($1) AND j.v4_round = 0 AND NOT j.reprobe AND j.state = 'planned'
		AND EXISTS (SELECT 1 FROM pqr.mon_job v WHERE v.target_id = j.target_id AND v.day = j.day AND v.probe = j.probe AND v.v4_round > 0)`,
		pq.Array(targets))
	return int(n), err
}

// RoundMajority is a target's majority over its observations from V4 round
// r's jobs, enriched as Recompute enriches a TLS majority. ok is false when
// no region reported in that round. tx acts as the service principal.
func RoundMajority(ctx context.Context, tx *sql.Tx, target int64, round int) (major Obs, ok bool, err error) {
	var protocol string
	if err := tx.QueryRowContext(ctx, `SELECT protocol FROM pqr.target WHERE id = $1`, target).Scan(&protocol); err != nil {
		return Obs{}, false, err
	}
	rs, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (o.region) o.region, o.at, o.detail FROM pqr.observation o JOIN pqr.mon_job j ON j.id = o.job_id
		WHERE o.target_id = $1 AND o.probe = $2 AND j.v4_round = $3 AND o.class IS NOT NULL ORDER BY o.region, o.at DESC, o.id DESC`,
		target, classProbe[protocol], round)
	if err != nil {
		return Obs{}, false, err
	}
	latest, at := map[string]Obs{}, map[string]time.Time{}
	var newest time.Time
	for rs.Next() {
		var region string
		var t time.Time
		var detail []byte
		var o Obs
		if err := rs.Scan(&region, &t, &detail); err != nil {
			rs.Close()
			return Obs{}, false, err
		}
		if err := json.Unmarshal(detail, &o); err != nil {
			rs.Close()
			return Obs{}, false, err
		}
		latest[region], at[region] = o, t
		if t.After(newest) {
			newest = t
		}
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return Obs{}, false, err
	}
	major, _, ok = Majority(latest, at)
	if ok && protocol == probemsg.ProtoTLS && major.KEX != nil {
		err = enrichTLS(ctx, tx, target, newest, &major)
	}
	return major, ok, err
}
