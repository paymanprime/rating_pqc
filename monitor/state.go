package monitor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/monitor/sched"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
)

// Windows for "each region's latest": P1a runs from every region daily; SSH,
// mail, DNSSEC and identity-provider jobs rotate through the regions, one a
// day, so three days cover them.
var window = map[string]time.Duration{
	probemsg.ProtoTLS: 36 * time.Hour,
}

const rotatingWindow = 4 * 24 * time.Hour

// Settle is how long a pending change waits for its re-probes.
const Settle = 2 * time.Hour

// RescoreArgs names a target whose confirmed state changed.
type RescoreArgs struct {
	Target int64 `json:"target"`
}

func insertObs(ctx context.Context, tx *sql.Tx, target, job int64, region, probe string, at time.Time, outcome string, o Obs) error {
	detail, err := json.Marshal(o)
	if err != nil {
		return err
	}
	var class any
	if o.Class != "" {
		class = o.Class
	}
	var jobID any
	if job > 0 {
		jobID = job
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO pqr.observation (target_id, job_id, region, probe, at, outcome, class, detail)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, target, jobID, region, probe, at, outcome, class, detail)
	return err
}

// Ingester reads result objects written by the probe hosts.
type Ingester struct {
	DB  *sql.DB
	Get func(ctx context.Context, key string) ([]byte, error)
	Now func() time.Time
}

// Ingest records one result object's observations and recomputes the
// targets they touch. An object whose key and contents disagree, or a job
// already done, is ignored: S3 may deliver an event twice.
func (in *Ingester) Ingest(ctx context.Context, key string) error {
	region, groupID, attempt, err := probemsg.ParseMonitorResultKey(key)
	if err != nil {
		return jobq.Permanent(err)
	}
	b, err := in.Get(ctx, key)
	if err != nil {
		return err
	}
	var r probemsg.Result
	if err := json.Unmarshal(b, &r); err != nil {
		return jobq.Permanent(fmt.Errorf("monitor: %s: %w", key, err))
	}
	if r.Kind != probemsg.KindMonitor || r.CheckID != probemsg.MonitorID || r.Region != region || r.GroupID != groupID || r.Attempt != attempt {
		return jobq.Permanent(fmt.Errorf("monitor: %s does not match its key", key))
	}
	now := time.Now()
	if in.Now != nil {
		now = in.Now()
	}
	return service(ctx, in.DB, func(tx *sql.Tx) error {
		touched := map[int64]bool{}
		for _, o := range r.Monitor {
			var target int64
			var jregion, state, probe string
			err := tx.QueryRowContext(ctx, `SELECT target_id, region, state, probe FROM pqr.mon_job WHERE id = $1 FOR UPDATE`, o.JobID).
				Scan(&target, &jregion, &state, &probe)
			if errors.Is(err, sql.ErrNoRows) {
				continue // purged since
			}
			if err != nil {
				return err
			}
			if target != o.TargetID || jregion != region || probe != o.Probe || (state != "sent" && state != "expired") {
				continue // not this group's, or already counted
			}
			at := o.StartedAt
			if at.IsZero() {
				at = r.StartedAt
			}
			if err := insertObs(ctx, tx, target, o.JobID, region, o.Probe, at, o.Outcome, Summarize(o, r.Certs)); err != nil {
				return err
			}
			if err := recordProviders(ctx, tx, target, o); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE pqr.mon_job SET state = 'done', done_at = $2 WHERE id = $1`, o.JobID, now); err != nil {
				return err
			}
			touched[target] = true
		}
		ids := make([]int64, 0, len(touched))
		for t := range touched {
			ids = append(ids, t)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for _, t := range ids {
			if err := Recompute(ctx, tx, t, now); err != nil {
				return err
			}
		}
		return nil
	})
}

type latestObs struct {
	region string
	at     time.Time
	obs    Obs
	job    sql.NullInt64
}

// Recompute takes each region's latest observation of the target's class
// probe, finds the majority, and moves the target's state:
//
//   - the first majority is the state;
//   - a majority equal to the state refreshes it (and drops a pending change);
//   - a different majority becomes a pending change, and the other two
//     regions are asked to re-probe now (at most once a region a day, inside
//     the six connections a day kept for re-probes);
//   - once the re-probes are in (or after Settle), the majority is taken
//     again: if it still differs the change is confirmed, the state moves and
//     every rating the target feeds is re-scored; if not, the change lapses.
func Recompute(ctx context.Context, tx *sql.Tx, target int64, now time.Time) error {
	var protocol string
	if err := tx.QueryRowContext(ctx, `SELECT protocol FROM pqr.target WHERE id = $1`, target).Scan(&protocol); err != nil {
		return err
	}
	probe := classProbe[protocol]
	win, ok := window[protocol]
	if !ok {
		win = rotatingWindow
	}
	rs, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (region) region, at, detail, job_id FROM pqr.observation
		WHERE target_id = $1 AND probe = $2 AND at > $3 AND class IS NOT NULL ORDER BY region, at DESC, id DESC`, target, probe, now.Add(-win))
	if err != nil {
		return err
	}
	latest := map[string]Obs{}
	at := map[string]time.Time{}
	var newest latestObs
	for rs.Next() {
		var l latestObs
		var detail []byte
		if err := rs.Scan(&l.region, &l.at, &detail, &l.job); err != nil {
			rs.Close()
			return err
		}
		if err := json.Unmarshal(detail, &l.obs); err != nil {
			rs.Close()
			return err
		}
		latest[l.region], at[l.region] = l.obs, l.at
		if l.at.After(newest.at) {
			newest = l
		}
	}
	rs.Close()
	major, worst, ok := Majority(latest, at)
	if !ok {
		return nil
	}
	if protocol == probemsg.ProtoTLS && major.KEX != nil {
		if err := enrichTLS(ctx, tx, target, now, &major); err != nil {
			return err
		}
	}
	mj, _ := json.Marshal(major)
	wj, _ := json.Marshal(worst)

	var cur, pending sql.NullString
	var pendingSince sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT class, pending, pending_since FROM pqr.observation_state WHERE target_id = $1 FOR UPDATE`, target).
		Scan(&cur, &pending, &pendingSince)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.observation_state (target_id, majority, worst, class, confirmed_at, observed_at)
			VALUES ($1, $2, $3, $4, $5, $6)`, target, mj, wj, major.Class, now, newest.at); err != nil {
			return err
		}
		return rescore(ctx, tx, target, now)
	case err != nil:
		return err
	}
	if major.Class == cur.String {
		_, err := tx.ExecContext(ctx, `UPDATE pqr.observation_state SET majority = $2, worst = $3, observed_at = $4, pending = NULL, pending_since = NULL
			WHERE target_id = $1`, target, mj, wj, newest.at)
		return err
	}
	if !pending.Valid || pending.String != major.Class {
		if _, err := tx.ExecContext(ctx, `UPDATE pqr.observation_state SET worst = $2, observed_at = $3, pending = $4, pending_since = $5
			WHERE target_id = $1`, target, wj, newest.at, major.Class, now); err != nil {
			return err
		}
		return reprobe(ctx, tx, target, probe, newest.region, now)
	}
	// The change is pending: decide once the re-probes are in, or after Settle.
	var waiting int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pqr.mon_job WHERE target_id = $1 AND reprobe AND probe = $2
		AND state IN ('planned', 'sent') AND at >= $3`, target, probe, pendingSince.Time.Add(-time.Minute)).Scan(&waiting); err != nil {
		return err
	}
	if waiting > 0 && now.Sub(pendingSince.Time) < Settle {
		_, err := tx.ExecContext(ctx, `UPDATE pqr.observation_state SET worst = $2, observed_at = $3 WHERE target_id = $1`, target, wj, newest.at)
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE pqr.observation_state SET majority = $2, worst = $3, class = $4, confirmed_at = $5,
		observed_at = $6, pending = NULL, pending_since = NULL WHERE target_id = $1`, target, mj, wj, major.Class, now, newest.at); err != nil {
		return err
	}
	return rescore(ctx, tx, target, now)
}

// enrichTLS adds P4's and P2's latest findings to a TLS majority.
func enrichTLS(ctx context.Context, tx *sql.Tx, target int64, now time.Time, major *Obs) error {
	var supported sql.NullBool
	var answers []byte
	err := tx.QueryRowContext(ctx, `SELECT (detail->'facts'->>'pq_supported')::boolean, detail->'facts'->'p4' FROM pqr.observation
		WHERE target_id = $1 AND probe = 'P4' AND outcome = 'ok' AND at > $2 ORDER BY at DESC LIMIT 1`, target, now.Add(-14*24*time.Hour)).Scan(&supported, &answers)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if supported.Valid && supported.Bool {
		major.KEX.PQSupported = true
		major.Summary += "; a hybrid is supported when offered"
	}
	if len(answers) > 0 && string(answers) != "null" {
		if major.Facts == nil {
			major.Facts = map[string]any{}
		}
		major.Facts["p4"] = json.RawMessage(answers)
	}
	rs, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (key) key, value FROM pqr.observation, jsonb_each(detail->'facts'->'p2')
		WHERE target_id = $1 AND probe = 'P2' AND at > $2 ORDER BY key, at DESC`, target, now.Add(-14*24*time.Hour))
	if err != nil {
		return err
	}
	defer rs.Close()
	p2 := map[string]json.RawMessage{}
	for rs.Next() {
		var k string
		var v json.RawMessage
		if err := rs.Scan(&k, &v); err != nil {
			return err
		}
		p2[k] = v
	}
	if len(p2) > 0 {
		if major.Facts == nil {
			major.Facts = map[string]any{}
		}
		major.Facts["p2"] = p2
	}
	return rs.Err()
}

// Reprobe asks every region to probe a target again now, with the probe that
// sets its state; TLS keeps the handshake record (Stage 4: a dispute's
// re-measurement). It returns the target, or sql.ErrNoRows if nothing
// monitors the endpoint. The table's key allows one such re-probe per
// region and day.
func Reprobe(ctx context.Context, tx *sql.Tx, host string, port int, protocol string, now time.Time) (int64, error) {
	var target int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM pqr.target WHERE host = $1 AND port = $2 AND protocol = $3 AND path = '' AND entity = ''`, host, port, protocol).Scan(&target); err != nil {
		return 0, err
	}
	probe, ok := classProbe[protocol]
	if !ok {
		return 0, fmt.Errorf("monitor: no probe for %s", protocol)
	}
	arg := ""
	if probe == "P1a" {
		arg = probemsg.ArgRecord
	}
	for _, r := range sched.Regions {
		if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.mon_job (target_id, day, probe, region, arg, at, conns, reprobe)
			VALUES ($1, $2::date, $3, $4, $5, $6, 1, true) ON CONFLICT DO NOTHING`, target, now.UTC().Format("2006-01-02"), probe, r, arg, now); err != nil {
			return 0, err
		}
	}
	return target, nil
}

// ClassProbe names the probe whose observations set a protocol's state.
func ClassProbe(protocol string) string { return classProbe[protocol] }

// reprobe asks the two regions other than the one that saw the change to
// probe again now. The table's key allows one re-probe per region, probe and
// day, which keeps re-probes inside the daily reserve.
func reprobe(ctx context.Context, tx *sql.Tx, target int64, probe, saw string, now time.Time) error {
	for _, r := range sched.Regions {
		if r == saw {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.mon_job (target_id, day, probe, region, arg, at, conns, reprobe)
			VALUES ($1, $2::date, $3, $4, '', $5, 1, true) ON CONFLICT DO NOTHING`, target, now.UTC().Format("2006-01-02"), probe, r, now); err != nil {
			return err
		}
	}
	return nil
}

func rescore(ctx context.Context, tx *sql.Tx, target int64, now time.Time) error {
	_, err := jobq.Insert(ctx, tx, KindRescoreTarget, fmt.Sprintf("%d:%d", target, now.UnixNano()), RescoreArgs{Target: target}, time.Time{})
	return err
}

// recordProviders records the identity providers a sign-in page led to
// (Stage 5): an OpenID issuer, or SAML metadata at a known place. Each is a
// discovered provider of every supplier the page's host belongs to, and
// becomes a target at the next plan.
func recordProviders(ctx context.Context, tx *sql.Tx, target int64, o probemsg.MonObs) error {
	if o.IDP == nil {
		return nil
	}
	for _, c := range o.IDP.Candidates {
		u, ok := ProviderURL(c.URL)
		if !ok {
			continue // a SAML provider whose metadata we cannot locate: shown, but the buyer must declare it
		}
		if _, err := tx.ExecContext(ctx, `SELECT pqr.idp_discovered($1, $2, $3, $4)`, target, c.Kind, u, o.IDP.Page); err != nil {
			return err
		}
	}
	return nil
}

// ProviderURL normalises an identity provider's URL for pqr.idp: HTTPS, a
// lower-case host, no user, port or fragment, printable, at most 600 bytes.
func ProviderURL(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || u.Hostname() == "" {
		return "", false
	}
	out := "https://" + strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")) + u.EscapedPath()
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	if len(out) > 600 || !providerRE.MatchString(out) {
		return "", false
	}
	return out, true
}

var providerRE = regexp.MustCompile(`^https://[a-z0-9.-]+(/[!-~]*)?$`)
