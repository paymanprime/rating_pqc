package freecheck

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/probe/record"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

type ingestArgs struct {
	Key string `json:"key"`
}

// ParseS3Event returns the object keys in an S3 event notification (as
// delivered to the results-events queue). Keys arrive URL-encoded.
func ParseS3Event(body []byte) ([]string, error) {
	var ev struct {
		Records []struct {
			EventName string `json:"eventName"`
			S3        struct {
				Object struct {
					Key string `json:"key"`
				} `json:"object"`
			} `json:"s3"`
		} `json:"Records"`
		Event string `json:"Event"` // s3:TestEvent when the notification is created
	}
	if err := json.Unmarshal(body, &ev); err != nil {
		return nil, err
	}
	var keys []string
	for _, r := range ev.Records {
		if !strings.HasPrefix(r.EventName, "ObjectCreated:") {
			continue
		}
		k, err := url.QueryUnescape(r.S3.Object.Key)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(k, "results/groups/") {
			keys = append(keys, k)
		}
	}
	return keys, nil
}

// EnqueueIngest records a results object for ingestion. The worker calls it
// for every key in the results-events queue.
func (d *Deps) EnqueueIngest(ctx context.Context, key string) error {
	if _, _, _, _, err := probemsg.ParseResultKey(key); err != nil {
		d.log().Warn("ignoring an unexpected results object", "key", key)
		return nil
	}
	_, err := jobq.Insert(ctx, d.DB, KindIngest, key, ingestArgs{key}, time.Time{})
	return err
}

// ingest stores one group's results: it checks the object against its key
// and the group it answers, stores certificates and observations, queues a
// retry from the other region for timeouts, resets and refusals, and starts
// classification when the check's last group is in.
func (d *Deps) ingest(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	a, err := args[ingestArgs](j)
	if err != nil {
		return err
	}
	region, checkID, groupID, attempt, err := probemsg.ParseResultKey(a.Key)
	if err != nil {
		return jobq.Permanent(err)
	}
	b, err := d.Results.Get(ctx, a.Key)
	if err != nil {
		return err
	}
	var r probemsg.Result
	if err := json.Unmarshal(b, &r); err != nil {
		return jobq.Permanent(fmt.Errorf("results object %s: %w", a.Key, err))
	}
	if (r.V != probemsg.Version && r.V != probemsg.Version1) || r.CheckID != checkID || r.GroupID != groupID || r.Attempt != attempt || r.Region != region {
		return jobq.Permanent(fmt.Errorf("results object %s does not match its key", a.Key))
	}
	var gCheck, gKind, gState, gRegion string
	var gAttempt int
	var msg []byte
	err = tx.QueryRowContext(ctx, `SELECT check_id, kind, state, region, attempt, message FROM probe_group WHERE id = $1 FOR UPDATE`, groupID).
		Scan(&gCheck, &gKind, &gState, &gRegion, &gAttempt, &msg)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // the check was deleted
	}
	if err != nil {
		return err
	}
	if gCheck != checkID || gKind != r.Kind || gAttempt != attempt || gRegion != region {
		return jobq.Permanent(fmt.Errorf("results object %s does not match group %d", a.Key, groupID))
	}
	if gState == "done" {
		return nil
	}
	var gm groupMessage
	_ = json.Unmarshal(msg, &gm)
	if r.V != gm.version() {
		return jobq.Permanent(fmt.Errorf("results object %s is version %d for a version %d group", a.Key, r.V, gm.version()))
	}
	allowed := map[int64]bool{}
	for _, t := range gm.Targets {
		allowed[t.EndpointID] = true
	}
	for _, f := range gm.Fetches {
		allowed[f.EndpointID] = true
	}
	// Certificates are public data, stored once by SHA-256.
	for k, der := range r.Certs {
		h := sha256.Sum256(der)
		if hex.EncodeToString(h[:]) != k {
			return jobq.Permanent(fmt.Errorf("results object %s: certificate key is not its SHA-256", a.Key))
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cert (sha256, der) VALUES ($1, $2) ON CONFLICT (sha256) DO UPDATE SET seen = now()`, h[:], der); err != nil {
			return err
		}
	}
	type retry struct{ probes []string }
	retries := map[int64]*retry{}
	hosts := map[int64]string{}
	for _, t := range gm.Targets {
		hosts[t.EndpointID] = t.Host
	}
	for _, o := range r.Observations {
		if !allowed[o.EndpointID] || o.Addr == "" {
			continue
		}
		var chain [][]byte
		for _, c := range o.Chain {
			h, err := hex.DecodeString(c)
			if err != nil || len(h) != 32 {
				return jobq.Permanent(fmt.Errorf("results object %s: bad certificate hash", a.Key))
			}
			chain = append(chain, h)
		}
		var transcript any
		if o.Transcript != "" {
			transcript = o.Transcript
		}
		digest := ""
		if o.RecordDigest != "" && gm.Record && o.Probe == "P1a" {
			if _, _, err := record.ParseKey(record.Key(record.KindFree, o.RecordDigest)); err != nil {
				return jobq.Permanent(fmt.Errorf("results object %s: record digest %q", a.Key, o.RecordDigest))
			}
			digest = o.RecordDigest
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO observation (endpoint_id, probe, region, src_addr, dst_addr, started_at, outcome,
				tls_version, cipher, curve_id, hrr, alpn, chain, transcript, group_id, attempt, connect_ms, handshake_ms, scts, mismatch, error, record_digest)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)
			ON CONFLICT DO NOTHING`,
			o.EndpointID, o.Probe, r.Region, r.SourceAddr, o.Addr, o.StartedAt, o.Outcome,
			nullInt(int(o.Version)), nullInt(int(o.Cipher)), nullInt(int(o.CurveID)), o.HRR, nullStr(o.ALPN), pq.Array(chain), transcript,
			groupID, attempt, o.ConnectMS, o.HandshakeMS, pq.Array(o.SCTs), nullStr(o.Mismatch), nullStr(truncate(o.Error, 500)), nullStr(digest)); err != nil {
			return err
		}
		if digest != "" { // the checker job verifies every record within the hour
			if _, err := tx.ExecContext(ctx, `INSERT INTO record_check (digest, check_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, digest, checkID); err != nil {
				return err
			}
			if _, err := jobq.Insert(ctx, tx, KindCheckRecord, digest, recordArgs{Digest: digest}, time.Time{}); err != nil {
				return err
			}
		}
		if attempt == 1 && tlsprobe.Retryable(o.Outcome) {
			rt := retries[o.EndpointID]
			if rt == nil {
				rt = &retry{}
				retries[o.EndpointID] = rt
			}
			rt.probes = append(rt.probes, o.Probe)
		}
	}
	// The codec hellos (R0.1): stored as sent and answered. A lost hello, and
	// a drop-test pattern that must repeat before it counts, are retried once
	// from the other region, with P1c: the codec probes run there only after a
	// P1 handshake completes, and P1c is the drop test's small classical hello.
	codecBy := map[int64]map[string]*probemsg.CodecObs{}
	for i := range r.Codec {
		c := &r.Codec[i]
		if !allowed[c.EndpointID] || c.Probe == "" {
			continue
		}
		offer, _ := json.Marshal(c.Offer)
		var alert any
		if c.Kind == codecprobe.KindAlert {
			alert = c.Alert
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO codec_observation (endpoint_id, probe, region, src_addr, dst_addr, started_at, group_id, attempt,
				offer, hello_bytes, outcome, lost, kind, tls_version, suite, grp, share_len, alert, downgrade, connect_ms, answer_ms, error)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)
			ON CONFLICT DO NOTHING`,
			c.EndpointID, truncate(c.Probe, 40), r.Region, r.SourceAddr, c.Addr, c.StartedAt, groupID, attempt,
			offer, c.HelloBytes, truncate(c.Outcome, 40), nullStr(c.Lost), nullStr(c.Kind), nullInt(int(c.Version)), nullInt(int(c.Suite)),
			nullInt(int(c.Group)), nullInt(c.ShareLen), alert, c.Downgrade, c.ConnectMS, c.AnswerMS, nullStr(truncate(c.Error, 500))); err != nil {
			return err
		}
		if codecBy[c.EndpointID] == nil {
			codecBy[c.EndpointID] = map[string]*probemsg.CodecObs{}
		}
		codecBy[c.EndpointID][c.Probe] = c
	}
	if attempt == 1 && gm.version() >= probemsg.Version {
		p1c := map[int64]codecprobe.P1{}
		for _, o := range r.Observations {
			if o.Probe == "P1c" {
				p1c[o.EndpointID] = codecprobe.P1{Outcome: o.Outcome, Group: o.CurveID}
			}
		}
		for id, by := range codecBy {
			var again []string
			for _, h := range []struct{ job, hello string }{{codecprobe.JobP4, codecprobe.H2}, {codecprobe.JobP4, codecprobe.H3},
				{codecprobe.JobP4, codecprobe.H4}, {codecprobe.JobDraft, codecprobe.Draft}} {
				if o := by[h.hello]; o != nil && o.Outcome == codecprobe.Lost {
					again = append(again, h.job)
				}
			}
			sc, lc, lh := codecprobe.StatusOfP1(p1c[id]), codecprobe.StatusOf(obsOf(by[codecprobe.LC])), codecprobe.StatusOf(obsOf(by[codecprobe.H1]))
			if by[codecprobe.LC] != nil && codecprobe.NeedsSecondRegion(codecprobe.Drop(sc, lc, lh)) {
				again = append(again, codecprobe.JobDrop)
			} else if lh == codecprobe.LostIt {
				again = append(again, codecprobe.JobP4) // H1 lost outside a drop pattern
			}
			if len(again) == 0 {
				continue
			}
			rt := retries[id]
			if rt == nil {
				rt = &retry{}
				retries[id] = rt
			}
			rt.probes = append(rt.probes, append([]string{"P1c"}, again...)...)
		}
	}
	for _, f := range r.Fetched {
		if !allowed[f.EndpointID] {
			continue
		}
		var hs [][]byte
		for _, c := range f.Certs {
			if h, err := hex.DecodeString(c); err == nil && len(h) == 32 {
				hs = append(hs, h)
			}
		}
		if len(hs) > 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE endpoint SET fetched = fetched || $2::bytea[] WHERE id = $1`, f.EndpointID, pq.Array(hs)); err != nil {
				return err
			}
		}
	}
	meta, _ := json.Marshal(map[string]any{"probe_host": r.ProbeHost, "source_addr": r.SourceAddr, "probe_version": r.ProbeVersion,
		"go_version": r.GoVersion, "denylist_serial": r.DenylistSerial, "peaks": r.Peaks, "started_at": r.StartedAt, "finished_at": r.FinishedAt})
	if _, err := tx.ExecContext(ctx, `UPDATE probe_group SET state = 'done', done_at = $2, result_key = $3, result_meta = $4 WHERE id = $1`,
		groupID, d.now(), a.Key, meta); err != nil {
		return err
	}
	if _, err := lockCheck(ctx, tx, checkID); err != nil {
		return err
	}
	// One retry, from another region, for what timed out, reset or was refused.
	if len(retries) > 0 && len(d.Regions) > 1 && gState != "abandoned" {
		var targets []probemsg.Target
		for _, t := range gm.Targets {
			if rt := retries[t.EndpointID]; rt != nil {
				targets = append(targets, probemsg.Target{EndpointID: t.EndpointID, Host: hosts[t.EndpointID], Probes: dedupe(rt.probes)})
			}
		}
		var addr string
		var cdn bool
		if err := tx.QueryRowContext(ctx, `SELECT host(addr), cdn FROM probe_group WHERE id = $1`, groupID).Scan(&addr, &cdn); err != nil {
			return err
		}
		if _, err := d.newGroup(ctx, tx, checkID, probemsg.KindProbe, addr, cdn, gm.withTargets(targets), d.regionFor(addr, region), 2, groupID); err != nil {
			return err
		}
	}
	return d.maybeClassify(ctx, tx, checkID)
}

// maybeClassify queues classification once no group of the check is still
// outstanding. The key carries the issuer-fetch round, so the second round
// classifies again.
func (d *Deps) maybeClassify(ctx context.Context, tx *sql.Tx, checkID string) error {
	var open, round int
	var state string
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM probe_group WHERE check_id = $1 AND state IN ('pending','sent')), fetch_round, state
		FROM free_check WHERE id = $1`, checkID).Scan(&open, &round, &state); err != nil {
		return err
	}
	if open > 0 || (state != StateProbing && state != StateClassifying) {
		return nil
	}
	_, err := jobq.Insert(ctx, tx, KindClassify, fmt.Sprintf("%s:r%d", checkID, round), checkArgs{checkID}, time.Time{})
	return err
}

func obsOf(c *probemsg.CodecObs) *codecprobe.Observation {
	if c == nil {
		return nil
	}
	return &c.Observation
}

func dedupe(ss []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func nullInt(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// ---------------------------------------------------------------- watchdog

// ScheduleWatchdog queues this minute's watchdog run; every worker calls it
// every minute, and the key makes it run once.
func (d *Deps) ScheduleWatchdog(ctx context.Context) error {
	_, err := jobq.Insert(ctx, d.DB, KindWatchdog, d.now().Truncate(time.Minute).Format(time.RFC3339), struct{}{}, time.Time{})
	return err
}

// SchedulePurge queues today's purge.
func (d *Deps) SchedulePurge(ctx context.Context) error {
	day := d.now().Format(time.DateOnly)
	_, err := jobq.Insert(ctx, d.DB, KindPurge, day, map[string]string{"day": day}, time.Time{})
	return err
}

// watchdog resends silent groups to the other region, gives up on groups
// silent for 20 minutes, classifies checks past their deadline, expires
// unverified checks after 24 hours and publishes the pipeline's metrics.
func (d *Deps) watchdog(ctx context.Context, tx *sql.Tx, _ jobq.Job) error {
	now := d.now()
	rows, err := tx.QueryContext(ctx, `SELECT g.id, g.check_id, g.kind, host(g.addr), g.cdn, g.message, g.attempt, g.region, g.sent_at
		FROM probe_group g WHERE g.state = 'sent' AND g.sent_at < $1 FOR UPDATE OF g SKIP LOCKED`, now.Add(-FetchWait))
	if err != nil {
		return err
	}
	type silent struct {
		id                        int64
		check, kind, region, addr string
		cdn                       bool
		msg                       []byte
		attempt                   int
		sent                      time.Time
	}
	var ss []silent
	for rows.Next() {
		var s silent
		var addr sql.NullString
		if err := rows.Scan(&s.id, &s.check, &s.kind, &addr, &s.cdn, &s.msg, &s.attempt, &s.region, &s.sent); err != nil {
			rows.Close()
			return err
		}
		s.addr = addr.String
		ss = append(ss, s)
	}
	rows.Close()
	touched := map[string]bool{}
	for _, s := range ss {
		age := now.Sub(s.sent)
		switch {
		case s.kind == probemsg.KindFetch && age >= FetchWait, age >= GroupGiveUp:
			if _, err := tx.ExecContext(ctx, `UPDATE probe_group SET state = 'abandoned' WHERE id = $1`, s.id); err != nil {
				return err
			}
			d.log().Warn("probe group abandoned", "group", s.id, "check", s.check, "region", s.region)
			touched[s.check] = true
		case s.kind == probemsg.KindProbe && age >= GroupResend && s.attempt == 1 && len(d.Regions) > 1:
			var gm groupMessage
			_ = json.Unmarshal(s.msg, &gm)
			if _, err := tx.ExecContext(ctx, `UPDATE probe_group SET state = 'abandoned' WHERE id = $1`, s.id); err != nil {
				return err
			}
			if _, err := d.newGroup(ctx, tx, s.check, s.kind, s.addr, s.cdn, gm.withTargets(gm.Targets), d.regionFor(s.addr, s.region), 2, s.id); err != nil {
				return err
			}
			d.log().Warn("probe group silent; resent to another region", "group", s.id, "check", s.check, "from", s.region)
		}
	}
	for c := range touched {
		if err := d.maybeClassify(ctx, tx, c); err != nil {
			return err
		}
	}
	// Checks past their deadline are classified with what has reported.
	rows, err = tx.QueryContext(ctx, `SELECT id, fetch_round FROM free_check WHERE state IN ('probing','classifying') AND probe_deadline < $1`, now)
	if err != nil {
		return err
	}
	var late []struct {
		id    string
		round int
	}
	for rows.Next() {
		var l struct {
			id    string
			round int
		}
		if err := rows.Scan(&l.id, &l.round); err != nil {
			rows.Close()
			return err
		}
		late = append(late, l)
	}
	rows.Close()
	for _, l := range late {
		if _, err := jobq.Insert(ctx, tx, KindClassify, fmt.Sprintf("%s:r%d", l.id, l.round), checkArgs{l.id}, time.Time{}); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE free_check SET state = 'expired' WHERE state = 'submitted' AND created_at < $1`, now.Add(-VerifyTTL)); err != nil {
		return err
	}
	return d.publishMetrics(ctx, tx)
}

func (d *Deps) publishMetrics(ctx context.Context, tx *sql.Tx) error {
	if d.Metrics == nil {
		return nil
	}
	now := d.now()
	var slow, failed, review, groups, retried int
	err := tx.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM free_check WHERE state IN ('verified','discovering','probing','classifying','rendering') AND verified_at < $1),
		(SELECT count(*) FROM free_check WHERE state = 'failed' AND failed_at > $2),
		(SELECT count(*) FROM endpoint e JOIN free_check c ON c.id = e.check_id WHERE e.status = 'review' AND e.reviewed_at IS NULL AND c.state = 'delivered'),
		(SELECT count(*) FROM probe_group WHERE kind = 'probe' AND sent_at > $2),
		(SELECT count(*) FROM probe_group WHERE kind = 'probe' AND sent_at > $2 AND attempt > 1)`,
		now.Add(-alarmCheckTime), now.Add(-time.Hour)).Scan(&slow, &failed, &review, &groups, &retried)
	if err != nil {
		return err
	}
	d.metric(ctx, "ChecksOver45Minutes", float64(slow))
	d.metric(ctx, "FailedChecksLastHour", float64(failed))
	d.metric(ctx, "EndpointsAwaitingReview", float64(review))
	if groups > 0 {
		d.metric(ctx, "ProbeGroupsRetriedPercent", 100*float64(retried)/float64(groups))
	} else {
		d.metric(ctx, "ProbeGroupsRetriedPercent", 0)
	}
	used, err := usedWhole(ctx, tx)
	if err != nil {
		return err
	}
	if d.CTLimits.WholeDomainPerHour > 0 {
		d.metric(ctx, "CTWholeDomainBudgetLeftPercent", 100*float64(d.CTLimits.WholeDomainPerHour-used)/float64(d.CTLimits.WholeDomainPerHour))
	}
	return d.publishStage2Metrics(ctx, tx)
}

func usedWhole(ctx context.Context, tx *sql.Tx) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT used FROM ct_budget WHERE hour = date_trunc('hour', now()) AND kind = 'whole'), 0)`).Scan(&n)
	return n, err
}
