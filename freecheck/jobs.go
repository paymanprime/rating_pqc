package freecheck

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/discovery"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
)

// Job kinds.
const (
	KindPlanDiscovery = "plan_discovery"
	KindDiscover      = "discover"
	KindPlanProbes    = "plan_probes"
	KindSendGroup     = "send_group"
	KindIngest        = "ingest"
	KindWatchdog      = "watchdog"
	KindClassify      = "classify"
	KindRender        = "render"
	KindDeliver       = "deliver"
	KindPurge         = "purge"
	KindApology       = "apology"
)

// Register adds every job kind to a queue, with the plan's time budgets as
// timeouts, and fails a check whose job runs out of attempts.
func (d *Deps) Register(q *jobq.Queue) {
	q.Kinds = map[string]jobq.Kind{
		KindPlanDiscovery: {Handler: d.planDiscovery, Timeout: time.Minute},
		KindDiscover:      {Handler: d.discover, Timeout: 10 * time.Minute},
		KindPlanProbes:    {Handler: d.planProbes, Timeout: 2 * time.Minute},
		KindSendGroup:     {Handler: d.sendGroup, Timeout: time.Minute, MaxAttempts: 8},
		KindIngest:        {Handler: d.ingest, Timeout: 2 * time.Minute},
		KindWatchdog:      {Handler: d.watchdog, Timeout: time.Minute, MaxAttempts: 1},
		KindClassify:      {Handler: d.classify, Timeout: 2 * time.Minute},
		KindRender:        {Handler: d.render, Timeout: 3 * time.Minute},
		KindDeliver:       {Handler: d.deliver, Timeout: time.Minute, MaxAttempts: 8},
		KindPurge:         {Handler: d.purge, Timeout: 10 * time.Minute},
		KindApology:       {Handler: d.apology, Timeout: time.Minute},
		KindCanary:        {Handler: d.canary, Timeout: time.Minute, MaxAttempts: 2},
		KindCheckRecord:   {Handler: d.checkRecord, Timeout: time.Minute},
	}
	q.OnDiscard = d.onDiscard
}

func args[T any](j jobq.Job) (T, error) {
	var a T
	if err := json.Unmarshal(j.Args, &a); err != nil {
		return a, jobq.Permanent(err)
	}
	return a, nil
}

// lockCheck locks a check's row for the rest of the transaction and returns
// its state.
func lockCheck(ctx context.Context, tx *sql.Tx, id string) (string, error) {
	var state string
	err := tx.QueryRowContext(ctx, `SELECT state FROM free_check WHERE id = $1 FOR UPDATE`, id).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", jobq.Permanent(fmt.Errorf("check %s is gone", id))
	}
	return state, err
}

// ---------------------------------------------------------------- discovery

type discoverArgs struct {
	CheckID string `json:"check_id"`
	Line    int    `json:"line"`
	Mode    string `json:"mode"`
}

// planDiscovery chooses each domain's mode against the hour's
// certificate-search budget and starts one discover job per accepted line.
func (d *Deps) planDiscovery(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	a, err := args[checkArgs](j)
	if err != nil {
		return err
	}
	state, err := lockCheck(ctx, tx, a.CheckID)
	if err != nil || state != StateVerified {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT line_no, kind, domain FROM check_line WHERE check_id = $1 AND kind <> 'rejected' ORDER BY line_no`, a.CheckID)
	if err != nil {
		return err
	}
	type line struct {
		no           int
		kind, domain string
	}
	var lines []line
	var domains []string
	for rows.Next() {
		var l line
		if err := rows.Scan(&l.no, &l.kind, &l.domain); err != nil {
			rows.Close()
			return err
		}
		lines = append(lines, l)
		if l.kind == "domain" {
			domains = append(domains, l.domain)
		}
	}
	rows.Close()
	modes, err := discovery.Plan(ctx, tx, domains, d.CTLimits)
	if err != nil {
		return err
	}
	var fast []string
	for _, dom := range domains {
		if modes[dom] != discovery.ModeWhole {
			fast = append(fast, dom)
		}
	}
	notes := map[string]any{}
	if len(fast) > 0 {
		notes["fast_path_domains"] = fast
	}
	nb, _ := json.Marshal(notes)
	if _, err := tx.ExecContext(ctx, `UPDATE free_check SET state = 'discovering', discovering_at = $2, fast_path = $3, notes = notes || $4::jsonb WHERE id = $1`,
		a.CheckID, d.now(), len(fast) > 0, nb); err != nil {
		return err
	}
	for _, l := range lines {
		mode := modes[l.domain]
		if l.kind == "host" {
			mode = "host"
		}
		if _, err := jobq.Insert(ctx, tx, KindDiscover, fmt.Sprintf("%s:%d", a.CheckID, l.no), discoverArgs{a.CheckID, l.no, mode}, time.Time{}); err != nil {
			return err
		}
	}
	return nil
}

// discover runs discovery for one line and stores its endpoints. The last
// line to finish starts probe planning.
func (d *Deps) discover(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	a, err := args[discoverArgs](j)
	if err != nil {
		return err
	}
	var l discovery.Line
	var done sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT line_no, name, kind, domain, discovered_at FROM check_line WHERE check_id = $1 AND line_no = $2`,
		a.CheckID, a.Line).Scan(&l.No, &l.Name, &l.Kind, &l.Domain, &done)
	if err != nil {
		return jobq.Permanent(err)
	}
	if done.Valid {
		return nil
	}
	set, err := d.Ref.CDN(ctx)
	if err != nil {
		d.log().Warn("CDN ranges unavailable; edge labels from CNAMEs only", "err", err)
	}
	dis := &discovery.Discoverer{CT: d.CT, DNS: d.DNS, CDN: set, Guard: d.Guard, Now: d.now}
	out, err := dis.Discover(ctx, l, a.Mode)
	if err != nil {
		return err
	}
	// Correct the hour's budget with the pages actually fetched.
	if a.Mode == discovery.ModeWhole {
		if err := discovery.Adjust(ctx, tx, discovery.BudgetWhole, out.WholePages-discovery.PagesPerDomain); err != nil {
			return err
		}
	}
	if a.Mode == discovery.ModeFastPath {
		if err := discovery.Adjust(ctx, tx, discovery.BudgetSingle, out.SinglePages-len(discovery.FastPathNames(l.Domain))); err != nil {
			return err
		}
	}
	for _, e := range out.Endpoints {
		if err := insertEndpoint(ctx, tx, a.CheckID, e); err != nil {
			return err
		}
	}
	info, _ := json.Marshal(map[string]any{"candidates": out.Candidates, "kept": len(out.Endpoints), "notes": out.Note(l),
		"ct_error": out.CTError, "truncated": out.Truncated})
	if _, err := tx.ExecContext(ctx, `UPDATE check_line SET discovered_at = now(), mode = $3, discovery = $4 WHERE check_id = $1 AND line_no = $2`,
		a.CheckID, a.Line, out.Mode, info); err != nil {
		return err
	}
	// Serialise the "am I last?" question on the check's row.
	if _, err := lockCheck(ctx, tx, a.CheckID); err != nil {
		return err
	}
	var left int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM check_line WHERE check_id = $1 AND kind <> 'rejected' AND discovered_at IS NULL`, a.CheckID).Scan(&left); err != nil {
		return err
	}
	if left == 0 {
		_, err = jobq.Insert(ctx, tx, KindPlanProbes, a.CheckID, checkArgs{a.CheckID}, time.Time{})
	}
	return err
}

func addrStrings(as []netip.Addr) []string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.String()
	}
	return out
}

func insertEndpoint(ctx context.Context, tx *sql.Tx, checkID string, e discovery.Endpoint) error {
	status, reason := "pending", any(nil)
	if e.OptedOut {
		status, reason = "not_measured", "opted out"
	} else if len(e.V4) == 0 {
		status, reason = "not_measured", "IPv6 only"
	}
	var spki any
	if e.IssuerSPKI != "" {
		if b, err := hex.DecodeString(e.IssuerSPKI); err == nil && len(b) == 32 {
			spki = b
		}
	}
	var edge any
	if e.Edge != "" {
		edge = e.Edge
	}
	var issuer any
	if e.IssuerClass != "" {
		issuer = e.IssuerClass
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO endpoint (check_id, host, source, score, addrs, addrs_v6, cname, ct_issuer, ct_issuer_spki, edge, status,
			not_measured_reason, line_no, domain)
		VALUES ($1, $2, $3, $4, $5::inet[], $6::inet[], $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT (check_id, host) DO UPDATE SET
			source = CASE WHEN EXCLUDED.source = 'typed' THEN 'typed' ELSE endpoint.source END,
			score = GREATEST(endpoint.score, EXCLUDED.score)`,
		checkID, e.Host, e.Source, e.Score, pq.Array(addrStrings(e.V4)), pq.Array(addrStrings(e.V6)), pq.Array(e.CNAMEs),
		issuer, spki, edge, status, reason, e.Line, e.Domain)
	return err
}

// ---------------------------------------------------------------- probe planning

type endpointAddrs struct {
	id     int64
	host   string
	domain string
	score  float64
	v4     []string
	edge   bool
}

// planProbes caps the check at 500 endpoints, groups them by address and
// queues one group per address.
func (d *Deps) planProbes(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	a, err := args[checkArgs](j)
	if err != nil {
		return err
	}
	state, err := lockCheck(ctx, tx, a.CheckID)
	if err != nil || state != StateDiscovering {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, host, domain, score, addrs::text[], edge IS NOT NULL FROM endpoint
		WHERE check_id = $1 AND status = 'pending' ORDER BY domain, score DESC, host`, a.CheckID)
	if err != nil {
		return err
	}
	var eps []endpointAddrs
	counts := map[string]int{}
	for rows.Next() {
		var e endpointAddrs
		if err := rows.Scan(&e.id, &e.host, &e.domain, &e.score, pq.Array(&e.v4), &e.edge); err != nil {
			rows.Close()
			return err
		}
		eps = append(eps, e)
		counts[e.domain]++
	}
	rows.Close()
	quota := discovery.Allocate(counts, discovery.MaxPerCheck)
	kept := map[string]int{}
	var drop []int64
	var keep []endpointAddrs
	for _, e := range eps {
		if kept[e.domain] < quota[e.domain] {
			kept[e.domain]++
			keep = append(keep, e)
		} else {
			drop = append(drop, e.id)
		}
	}
	if len(drop) > 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM endpoint WHERE id = ANY($1)`, pq.Array(drop)); err != nil {
			return err
		}
		nb, _ := json.Marshal(map[string]any{"check_cap": fmt.Sprintf("this check found more than %d hosts; %d lower-ranked hosts were not measured", discovery.MaxPerCheck, len(drop))})
		if _, err := tx.ExecContext(ctx, `UPDATE free_check SET notes = notes || $2::jsonb WHERE id = $1`, a.CheckID, nb); err != nil {
			return err
		}
	}
	// One group per address: P1a, P1b and P1c at an endpoint's first IPv4
	// address, P1a at its second. Under R0.1 the first address also gets P4
	// and the drop and draft tests.
	ps, err := d.probeSet(ctx, tx, a.CheckID)
	if err != nil {
		return err
	}
	set, _ := d.Ref.CDN(ctx)
	groups := map[string][]probemsg.Target{}
	for _, e := range keep {
		for i, addr := range e.v4 {
			if i > 1 {
				break
			}
			probes := []string{"P1a", "P1b", "P1c"}
			if ps == probemsg.ProbeSetR01 {
				probes = r01Probes
			}
			if i == 1 {
				probes = []string{"P1a"}
			}
			addr = strings.TrimSuffix(addr, "/32")
			groups[addr] = append(groups[addr], probemsg.Target{EndpointID: e.id, Host: e.host, Probes: probes})
		}
	}
	addrs := make([]string, 0, len(groups))
	for addr := range groups {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)
	var deadline time.Time
	if err := tx.QueryRowContext(ctx, `SELECT probe_deadline FROM free_check WHERE id = $1`, a.CheckID).Scan(&deadline); err != nil {
		return err
	}
	for _, addr := range addrs {
		ap, err := netip.ParseAddr(addr)
		if err != nil {
			continue
		}
		cdn := set.Lookup(ap) != ""
		gm := groupMessage{Targets: groups[addr]}
		if ps == probemsg.ProbeSetR01 {
			gm.V, gm.ProbeSet, gm.AfterP1, gm.Record = probemsg.Version, ps, r01AfterP1, true
		}
		if _, err := d.newGroup(ctx, tx, a.CheckID, probemsg.KindProbe, addr, cdn, gm, d.regionFor(addr, ""), 1, 0); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE free_check SET state = 'probing', probing_at = $2 WHERE id = $1`, a.CheckID, d.now()); err != nil {
		return err
	}
	if len(addrs) == 0 {
		_, err = jobq.Insert(ctx, tx, KindClassify, a.CheckID+":r0", checkArgs{a.CheckID}, time.Time{})
	}
	return err
}

// regionFor spreads first attempts over the regions by address, and sends a
// retry to a region other than the one that failed.
func (d *Deps) regionFor(addr, not string) string {
	if len(d.Regions) == 0 {
		return ""
	}
	h := fnv.New32a()
	h.Write([]byte(addr))
	i := int(h.Sum32() % uint32(len(d.Regions)))
	for k := 0; k < len(d.Regions); k++ {
		r := d.Regions[(i+k)%len(d.Regions)]
		if r != not {
			return r
		}
	}
	return ""
}

type groupMessage struct {
	Targets      []probemsg.Target `json:"targets,omitempty"`
	Fetches      []probemsg.Fetch  `json:"fetches,omitempty"`
	StopSubjects []string          `json:"stop_subjects,omitempty"`
	// Version 2 (R0.1). V is 0 for a version 1 group: groups of checks on the
	// R0 probe set stay version 1, so a prober not yet upgraded runs them.
	V        int      `json:"v,omitempty"`
	ProbeSet string   `json:"probe_set,omitempty"`
	AfterP1  []string `json:"after_p1,omitempty"`
	Record   bool     `json:"record,omitempty"`
}

// version is the probemsg version of a stored group.
func (gm groupMessage) version() int {
	if gm.V == 0 {
		return probemsg.Version1
	}
	return gm.V
}

// withTargets copies the version 2 settings with other targets, for a retry.
func (gm groupMessage) withTargets(t []probemsg.Target) groupMessage {
	return groupMessage{Targets: t, V: gm.V, ProbeSet: gm.ProbeSet, AfterP1: gm.AfterP1, Record: gm.Record}
}

// R0.1's free-check probes at an endpoint's first address, and the ones
// that run only after a P1 handshake completed (Stage 2 plan, "Where each
// probe runs"): nine connections per endpoint, eighteen with one retry each.
var (
	r01Probes  = []string{"P1a", "P1b", "P1c", codecprobe.JobP4, codecprobe.JobDrop, codecprobe.JobDraft}
	r01AfterP1 = []string{codecprobe.JobP4, codecprobe.JobDrop, codecprobe.JobDraft}
)

// probeSet returns the check's probe set, fixing it from the flag on first use.
func (d *Deps) probeSet(ctx context.Context, tx *sql.Tx, checkID string) (string, error) {
	var ps sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT probe_set FROM free_check WHERE id = $1`, checkID).Scan(&ps); err != nil {
		return "", err
	}
	if ps.Valid {
		return ps.String, nil
	}
	on, err := BoolFlag(ctx, tx, FlagProbeSetR01)
	if err != nil {
		return "", err
	}
	set := probemsg.ProbeSetR0
	if on {
		set = probemsg.ProbeSetR01
	}
	_, err = tx.ExecContext(ctx, `UPDATE free_check SET probe_set = $2 WHERE id = $1`, checkID, set)
	return set, err
}

// newGroup stores a group and queues its sending.
func (d *Deps) newGroup(ctx context.Context, tx *sql.Tx, checkID, kind, addr string, cdn bool, gm groupMessage,
	region string, attempt int, retryOf int64) (int64, error) {
	msg, _ := json.Marshal(gm)
	var a, r any
	if addr != "" {
		a = addr
	}
	if retryOf != 0 {
		r = retryOf
	}
	var id int64
	err := tx.QueryRowContext(ctx, `INSERT INTO probe_group (check_id, kind, addr, cdn, message, attempt, region, state, retry_of)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', $8) RETURNING id`, checkID, kind, a, cdn, msg, attempt, region, r).Scan(&id)
	if err != nil {
		return 0, err
	}
	_, err = jobq.Insert(ctx, tx, KindSendGroup, fmt.Sprint(id), groupArgs{GroupID: id}, time.Time{})
	return id, err
}

type groupArgs struct {
	GroupID int64 `json:"group_id"`
}

// sendGroup puts one group on its region's queue. The FIFO deduplication ID
// is the group and attempt, so a resend after a crash is dropped by SQS.
func (d *Deps) sendGroup(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	a, err := args[groupArgs](j)
	if err != nil {
		return err
	}
	var g probemsg.Group
	var addr sql.NullString
	var msg []byte
	var state string
	err = tx.QueryRowContext(ctx, `SELECT g.check_id, g.kind, host(g.addr), g.cdn, g.message, g.attempt, g.region, g.state, c.probe_deadline
		FROM probe_group g JOIN free_check c ON c.id = g.check_id WHERE g.id = $1 FOR UPDATE OF g`, a.GroupID).
		Scan(&g.CheckID, &g.Kind, &addr, &g.CDN, &msg, &g.Attempt, &g.Region, &state, &g.Deadline)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // the check was deleted
	}
	if err != nil {
		return err
	}
	if state != "pending" {
		return nil
	}
	var gm groupMessage
	if err := json.Unmarshal(msg, &gm); err != nil {
		return jobq.Permanent(err)
	}
	g.V, g.GroupID, g.Targets, g.Fetches, g.StopSubjects = gm.version(), a.GroupID, gm.Targets, gm.Fetches, gm.StopSubjects
	g.ProbeSet, g.AfterP1, g.Record = gm.ProbeSet, gm.AfterP1, gm.Record
	if addr.Valid {
		g.Addr, g.Port = addr.String, 443
	}
	if g.Kind == probemsg.KindFetch {
		g.Deadline = d.now().Add(FetchWait)
	}
	if err := g.Validate(); err != nil {
		return jobq.Permanent(err)
	}
	if err := d.Probes.Send(ctx, g.Region, g); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE probe_group SET state = 'sent', sent_at = $2 WHERE id = $1`, a.GroupID, d.now())
	return err
}
