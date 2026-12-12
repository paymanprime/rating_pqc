package freecheck

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/refdata"
)

type epRow struct {
	id          int64
	host        string
	status      string
	edge        sql.NullString
	ctClass     sql.NullString
	ctSPKI      []byte
	fetched     [][]byte
	notMeasured sql.NullString
}

type obsRow struct {
	endpoint int64
	classify.Observation
	chainHashes [][]byte
}

// anchors returns the classifier's anchors for a check: the Chrome Root
// Store in force, plus the lab PKI for a lab check while the flag is on.
func (d *Deps) anchors(ctx context.Context, tx *sql.Tx, checkID string) ([]classify.Anchor, int64, string, error) {
	snap, lg, err := d.Ref.RootStore(ctx)
	if err != nil {
		return nil, 0, "", fmt.Errorf("root store: %w", err)
	}
	anchors := classify.FromStore(snap.Anchors)
	var lab bool
	if err := tx.QueryRowContext(ctx, `SELECT lab FROM free_check WHERE id = $1`, checkID).Scan(&lab); err != nil {
		return nil, 0, "", err
	}
	if lab {
		on, err := BoolFlag(ctx, tx, FlagLab)
		if err != nil {
			return nil, 0, "", err
		}
		if on {
			certs, err := d.Ref.LabAnchors(ctx)
			if err != nil {
				return nil, 0, "", err
			}
			for _, c := range certs {
				anchors = append(anchors, classify.Anchor{Cert: c, EnforceExpiry: true, EnforceConstraints: true})
			}
		}
	}
	id, err := snapshotID(ctx, tx, lg, len(snap.Anchors))
	return anchors, id, snap.Commit, err
}

// snapshotID returns the refdata_snapshot row for the root store in force,
// creating it the first time a check uses it.
func snapshotID(ctx context.Context, tx *sql.Tx, lg *refdata.LastGood, rows int) (int64, error) {
	raw, err := hex.DecodeString(lg.RawSHA256)
	if err != nil {
		return 0, err
	}
	var id int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM refdata_snapshot WHERE source = 'chrome_root_store' AND raw_sha256 = $1 ORDER BY id LIMIT 1`, raw).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO refdata_snapshot (source, fetched_at, upstream_id, raw_sha256, row_count, status)
		VALUES ('chrome_root_store', $1, $2, $3, $4, 'ok') RETURNING id`, lg.FetchedAt, lg.UpstreamID, raw, rows).Scan(&id)
	return id, err
}

func (d *Deps) loadCerts(ctx context.Context, tx *sql.Tx, hashes [][]byte) (map[string]*x509.Certificate, error) {
	out := map[string]*x509.Certificate{}
	if len(hashes) == 0 {
		return out, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT sha256, der FROM cert WHERE sha256 = ANY($1)`, pq.Array(hashes))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var h, der []byte
		if err := rows.Scan(&h, &der); err != nil {
			return nil, err
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		out[string(h)] = c
	}
	return out, rows.Err()
}

// classify assigns classes and findings. If an endpoint has no valid path and
// its chain names an issuer URL, it first sends one issuer-fetch round to a
// probe host and returns; the round's results start classification again.
func (d *Deps) classify(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	a, err := args[checkArgs](j)
	if err != nil {
		return err
	}
	state, err := lockCheck(ctx, tx, a.CheckID)
	if err != nil || (state != StateProbing && state != StateClassifying) {
		return err
	}
	now := d.now()
	var round int
	var deadline time.Time
	if err := tx.QueryRowContext(ctx, `SELECT fetch_round, probe_deadline FROM free_check WHERE id = $1`, a.CheckID).Scan(&round, &deadline); err != nil {
		return err
	}
	// Past the deadline, whatever has not reported is given up.
	if !now.Before(deadline) {
		if _, err := tx.ExecContext(ctx, `UPDATE probe_group SET state = 'abandoned' WHERE check_id = $1 AND state IN ('pending','sent')`, a.CheckID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE free_check SET state = 'classifying', classifying_at = COALESCE(classifying_at, $2) WHERE id = $1`, a.CheckID, now); err != nil {
		return err
	}
	anchors, snapID, _, err := d.anchors(ctx, tx, a.CheckID)
	if err != nil {
		return err
	}
	eps, obs, certs, err := d.loadEvidence(ctx, tx, a.CheckID)
	if err != nil {
		return err
	}
	codec, err := loadCodec(ctx, tx, a.CheckID)
	if err != nil {
		return err
	}
	results := map[int64]classify.EndpointResult{}
	var fetches []probemsg.Fetch
	for _, e := range eps {
		if e.status != "pending" {
			continue
		}
		in := classify.EndpointInput{Host: e.host, Now: now, Anchors: anchors, Edge: e.edge.String,
			CTIssuerSPKI: e.ctSPKI, CTIssuerClass: e.ctClass.String, Codec: codec[e.id]}
		for _, h := range e.fetched {
			if c := certs[string(h)]; c != nil && len(in.Fetched) < classify.MaxFetches {
				in.Fetched = append(in.Fetched, c)
			}
		}
		for _, o := range obs[e.id] {
			ob := o.Observation
			for _, h := range o.chainHashes {
				if c := certs[string(h)]; c != nil {
					ob.Chain = append(ob.Chain, c)
				} else {
					ob.Chain = nil // a certificate we could not parse: no chain
					break
				}
			}
			in.Obs = append(in.Obs, ob)
		}
		res := classify.ClassifyEndpoint(in, d.Rule)
		results[e.id] = res
		if len(res.FetchURLs) > 0 {
			fetches = append(fetches, probemsg.Fetch{EndpointID: e.id, Host: e.host, URLs: res.FetchURLs})
		}
	}
	if len(fetches) > 0 && round == 0 && now.Before(deadline) && len(d.Regions) > 0 {
		var stop []string
		for _, h := range classify.SubjectHashes(anchors) {
			stop = append(stop, hex.EncodeToString(h[:]))
		}
		if len(fetches) > probemsg.MaxFetches {
			fetches = fetches[:probemsg.MaxFetches]
		}
		if _, err := d.newGroup(ctx, tx, a.CheckID, probemsg.KindFetch, "", false, groupMessage{Fetches: fetches, StopSubjects: stop}, d.Regions[0], 1, 0); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE free_check SET fetch_round = 1 WHERE id = $1`, a.CheckID)
		return err
	}
	for id, res := range results {
		if err := writeResult(ctx, tx, id, res); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE free_check SET state = 'rendering', rendering_at = $2, classifier = $3, rootstore_id = $4 WHERE id = $1`,
		a.CheckID, now, classify.Version+" "+d.Rule.ID, snapID); err != nil {
		return err
	}
	return enqueueRender(ctx, tx, a.CheckID)
}

func (d *Deps) loadEvidence(ctx context.Context, tx *sql.Tx, checkID string) ([]epRow, map[int64][]obsRow, map[string]*x509.Certificate, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, host, status, edge, ct_issuer, ct_issuer_spki, fetched, not_measured_reason
		FROM endpoint WHERE check_id = $1 ORDER BY id`, checkID)
	if err != nil {
		return nil, nil, nil, err
	}
	var eps []epRow
	var hashes [][]byte
	for rows.Next() {
		var e epRow
		if err := rows.Scan(&e.id, &e.host, &e.status, &e.edge, &e.ctClass, &e.ctSPKI, pq.Array(&e.fetched), &e.notMeasured); err != nil {
			rows.Close()
			return nil, nil, nil, err
		}
		eps = append(eps, e)
		hashes = append(hashes, e.fetched...)
	}
	rows.Close()
	rows, err = tx.QueryContext(ctx, `SELECT o.endpoint_id, o.probe, o.region, host(o.dst_addr), o.outcome, COALESCE(o.tls_version, 0),
			COALESCE(o.curve_id, 0), COALESCE(o.hrr, false), o.chain, o.scts
		FROM observation o JOIN endpoint e ON e.id = o.endpoint_id WHERE e.check_id = $1 ORDER BY o.id`, checkID)
	if err != nil {
		return nil, nil, nil, err
	}
	obs := map[int64][]obsRow{}
	for rows.Next() {
		var o obsRow
		var addr string
		var version, curve int
		var scts [][]byte
		if err := rows.Scan(&o.endpoint, &o.Probe, &o.Region, &addr, &o.Outcome, &version, &curve, &o.HRR, pq.Array(&o.chainHashes), pq.Array(&scts)); err != nil {
			rows.Close()
			return nil, nil, nil, err
		}
		o.Addr, _ = netip.ParseAddr(addr)
		o.Version, o.CurveID = uint16(version), uint16(curve)
		for _, s := range scts {
			if t, err := classify.ParseSCT(s); err == nil {
				o.SCTs = append(o.SCTs, t)
			}
		}
		obs[o.endpoint] = append(obs[o.endpoint], o)
		hashes = append(hashes, o.chainHashes...)
	}
	rows.Close()
	certs, err := d.loadCerts(ctx, tx, hashes)
	return eps, obs, certs, err
}

// loadCodec reads a check's codec hellos (R0.1) for the classifier.
func loadCodec(ctx context.Context, tx *sql.Tx, checkID string) (map[int64][]classify.CodecObs, error) {
	rows, err := tx.QueryContext(ctx, `SELECT o.endpoint_id, o.region, o.attempt, o.probe, o.outcome, COALESCE(o.lost, ''), COALESCE(o.kind, ''),
			COALESCE(o.tls_version, 0), COALESCE(o.suite, 0), COALESCE(o.grp, 0), COALESCE(o.share_len, 0), COALESCE(o.alert, 0), COALESCE(o.downgrade, false)
		FROM codec_observation o JOIN endpoint e ON e.id = o.endpoint_id WHERE e.check_id = $1 ORDER BY o.id`, checkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]classify.CodecObs{}
	for rows.Next() {
		var id int64
		var c classify.CodecObs
		var version, suite, grp int
		o := &c.Obs
		if err := rows.Scan(&id, &c.Region, &c.Attempt, &o.Probe, &o.Outcome, &o.Lost, &o.Kind, &version, &suite, &grp, &o.ShareLen, &o.Alert, &o.Downgrade); err != nil {
			return nil, err
		}
		o.Version, o.Suite, o.Group = uint16(version), uint16(suite), uint16(grp)
		out[id] = append(out[id], c)
	}
	return out, rows.Err()
}

// pathsJSON is the endpoint.paths column: for every distinct chain served,
// its addresses, the served certificates and the paths valid now and at the
// cutoff, as SHA-256 hex.
type pathsJSON struct {
	Decisive string      `json:"decisive"`
	Chains   []chainJSON `json:"chains"`
}

type chainJSON struct {
	Key         string     `json:"key"`
	Class       string     `json:"class"`
	Addrs       []string   `json:"addrs"`
	Served      []string   `json:"served"`
	Now         [][]string `json:"now"`
	Cutoff      [][]string `json:"cutoff"`
	UsedFetched bool       `json:"used_fetched,omitempty"`
	Review      string     `json:"review,omitempty"`
}

func certHex(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return hex.EncodeToString(h[:])
}

func pathHex(ps []classify.Path) [][]string {
	out := [][]string{}
	for _, p := range ps {
		var hs []string
		for _, c := range p {
			hs = append(hs, certHex(c))
		}
		out = append(out, hs)
	}
	return out
}

func writeResult(ctx context.Context, tx *sql.Tx, id int64, res classify.EndpointResult) error {
	var class, basis, eReason, review, notMeasured any
	var paths []byte
	if res.Status == classify.StatusNotMeasured {
		notMeasured = res.NotMeasuredReason
	} else {
		class = res.Class.String()
		dec := res.Decisive.Result
		if dec.Basis != "" {
			basis = dec.Basis
		}
		if dec.Reason != "" && res.Class == classify.ClassE {
			eReason = string(dec.Reason)
		}
		pj := pathsJSON{Decisive: res.Decisive.Key}
		for _, c := range res.Chains {
			cj := chainJSON{Key: c.Key, Class: c.Result.Class.String(), Now: pathHex(c.Result.ValidNow), Cutoff: pathHex(c.Result.ValidAtCut),
				UsedFetched: c.Result.UsedFetched, Review: c.Result.ReviewReason}
			for _, a := range c.Addrs {
				cj.Addrs = append(cj.Addrs, a.String())
			}
			for _, s := range c.Served {
				cj.Served = append(cj.Served, certHex(s))
			}
			pj.Chains = append(pj.Chains, cj)
		}
		paths, _ = json.Marshal(pj)
		if res.Status == classify.StatusReview {
			review = res.Decisive.Result.ReviewReason
			for _, c := range res.Chains {
				if c.Result.Review {
					review = c.Result.ReviewReason
				}
			}
		}
	}
	var p4, drop, draft any
	if res.Stage2.Ran {
		p4, drop, draft = string(res.Stage2.Policy), string(res.Stage2.Drop), res.Stage2.Draft
	}
	if _, err := tx.ExecContext(ctx, `UPDATE endpoint SET class = $2, status = $3, basis = $4, paths = $5, e_reason = $6, review_reason = $7,
			not_measured_reason = COALESCE($8, not_measured_reason), p4_class = $9, drop_finding = $10, draft = $11 WHERE id = $1`,
		id, class, res.Status, basis, nullBytes(paths), eReason, review, notMeasured, p4, drop, draft); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM finding WHERE endpoint_id = $1`, id); err != nil {
		return err
	}
	for _, f := range res.Findings {
		detail, _ := json.Marshal(f.Detail)
		if f.Detail == nil {
			detail = []byte("{}")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO finding (endpoint_id, code, detail) VALUES ($1, $2, $3)`, id, f.Code, detail); err != nil {
			return err
		}
	}
	return nil
}

func nullBytes(b []byte) any {
	if b == nil {
		return nil
	}
	return b
}
