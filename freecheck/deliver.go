package freecheck

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/pki/ccadb"
	"github.com/paymanprime/rating_pqc/pki/keyclass"
	"github.com/paymanprime/rating_pqc/probe/probemsg"
	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
	"github.com/paymanprime/rating_pqc/report"
)

// enqueueRender queues rendering for the check's current revision.
func enqueueRender(ctx context.Context, tx *sql.Tx, id string) error {
	var rev int
	if err := tx.QueryRowContext(ctx, `SELECT revision FROM free_check WHERE id = $1`, id).Scan(&rev); err != nil {
		return err
	}
	_, err := jobq.Insert(ctx, tx, KindRender, fmt.Sprintf("%s:%s:r%d", id, report.TemplateVersion, rev), checkArgs{id}, time.Time{})
	return err
}

// Rerun classifies a check again from its stored observations, renders it
// and delivers the corrected report: the severity-1 procedure after a
// classifier fix, or after a person has resolved an endpoint under review.
func (d *Deps) Rerun(ctx context.Context, id string, reclassify bool) error {
	return storeTx(ctx, d.DB, func(tx *sql.Tx) error {
		state, err := lockCheck(ctx, tx, id)
		if err != nil {
			return err
		}
		if state != StateDelivered && state != StateRendering && state != StateClassifying {
			return fmt.Errorf("check %s is %s; only a classified check can be rerun", id, state)
		}
		var rev int
		if err := tx.QueryRowContext(ctx, `UPDATE free_check SET revision = revision + 1 WHERE id = $1 RETURNING revision`, id).Scan(&rev); err != nil {
			return err
		}
		if reclassify {
			if _, err := tx.ExecContext(ctx, `UPDATE endpoint SET status = 'pending', class = NULL WHERE check_id = $1 AND status <> 'not_measured' AND reviewed_at IS NULL`, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE free_check SET state = 'classifying', probe_deadline = LEAST(probe_deadline, now()) WHERE id = $1`, id); err != nil {
				return err
			}
			_, err := jobq.Insert(ctx, tx, KindClassify, fmt.Sprintf("%s:rerun%d", id, rev), checkArgs{id}, time.Time{})
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE free_check SET state = 'rendering' WHERE id = $1`, id); err != nil {
			return err
		}
		return enqueueRender(ctx, tx, id)
	})
}

// ReportKey is a report file's key in the reports bucket.
func ReportKey(checkID, name string) string { return "reports/" + checkID + "/" + name }

// ReportFiles are the files rendered for every check.
var ReportFiles = []string{report.NameHTML, report.NameCSV, report.NameJSON, report.NamePDF, report.NameManifest}

// BuildReport assembles the report model from the database.
func (d *Deps) BuildReport(ctx context.Context, q *sql.Tx, checkID string) (*report.Report, error) {
	r := &report.Report{CheckID: checkID, GeneratedAt: d.now()}
	var notes []byte
	var commit sql.NullString
	err := q.QueryRowContext(ctx, `SELECT c.notes, s.upstream_id FROM free_check c LEFT JOIN refdata_snapshot s ON s.id = c.rootstore_id WHERE c.id = $1`, checkID).
		Scan(&notes, &commit)
	if err != nil {
		return nil, err
	}
	m := report.Method{Rule: "From 00:00 UTC on 15 March 2027, Chrome (and Edge, which applies the same rule) treats a certificate chain to the Chrome Root Store as untrusted if any CA certificate in it, the root included, has an ECDSA P-256 key. Each endpoint's paths to the store's anchors are enumerated from the certificates it served, each path is validated on its own now and at the cutoff, and the class follows from which paths survive and whether they contain a P-256 CA key.",
		ClassifierVersion: classify.Version, TemplateVersion: report.TemplateVersion, RootStore: commit.String,
		NotMeasured: report.StandardNotMeasured}
	var n map[string]any
	_ = json.Unmarshal(notes, &n)
	if fp, ok := n["fast_path_domains"].([]any); ok && len(fp) > 0 {
		var ds []string
		for _, x := range fp {
			ds = append(ds, fmt.Sprint(x))
		}
		m.Notes = append(m.Notes, "Certificate search was short of its hourly budget, so these domains were checked by the fast path (the apex, www and 12 standard names): "+strings.Join(ds, ", ")+".")
	}
	if c, ok := n["check_cap"].(string); ok {
		m.Notes = append(m.Notes, strings.ToUpper(c[:1])+c[1:]+".")
	}
	// Lines: refused ones are listed; discovery notes join the method note.
	rows, err := q.QueryContext(ctx, `SELECT line_no, raw, kind, COALESCE(reason, ''), COALESCE(discovery->'notes', '[]') FROM check_line WHERE check_id = $1 ORDER BY line_no`, checkID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var no int
		var raw, kind, reason string
		var dn []byte
		if err := rows.Scan(&no, &raw, &kind, &reason, &dn); err != nil {
			rows.Close()
			return nil, err
		}
		if kind == "rejected" {
			r.NotChecked = append(r.NotChecked, report.LineNote{Line: no, Input: raw, Reason: reason})
			continue
		}
		var ln []string
		_ = json.Unmarshal(dn, &ln)
		m.Notes = append(m.Notes, ln...)
	}
	rows.Close()
	// Probe metadata.
	rows, err = q.QueryContext(ctx, `SELECT region, result_meta FROM probe_group WHERE check_id = $1 AND result_meta IS NOT NULL`, checkID)
	if err != nil {
		return nil, err
	}
	regions, srcs, probeVersions, goVersions := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for rows.Next() {
		var region string
		var meta []byte
		if err := rows.Scan(&region, &meta); err != nil {
			rows.Close()
			return nil, err
		}
		var mm struct {
			Source       string    `json:"source_addr"`
			ProbeVersion string    `json:"probe_version"`
			GoVersion    string    `json:"go_version"`
			Started      time.Time `json:"started_at"`
			Finished     time.Time `json:"finished_at"`
		}
		_ = json.Unmarshal(meta, &mm)
		regions[region], srcs[mm.Source], probeVersions[mm.ProbeVersion], goVersions[mm.GoVersion] = true, true, true, true
		if m.MeasuredFrom.IsZero() || mm.Started.Before(m.MeasuredFrom) {
			m.MeasuredFrom = mm.Started
		}
		if mm.Finished.After(m.MeasuredTo) {
			m.MeasuredTo = mm.Finished
		}
	}
	rows.Close()
	m.Regions, m.SourceAddrs = keys(regions), keys(srcs)
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(probe_set, '') FROM free_check WHERE id = $1`, checkID).Scan(&m.ProbeSet); err != nil {
		return nil, err
	}
	m.ProbeVersion, m.GoVersion = strings.Join(keys(probeVersions), ", "), strings.Join(keys(goVersions), ", ")
	if m.MeasuredFrom.IsZero() {
		m.MeasuredFrom, m.MeasuredTo = r.GeneratedAt, r.GeneratedAt
	}
	r.Method = m

	owners := map[string]string{}
	if es, err := d.Ref.CCADB(ctx); err == nil {
		owners = ownerIndex(es)
	} else {
		d.log().Warn("CCADB index unavailable; CA owners left blank", "err", err)
	}
	if err := d.addEndpoints(ctx, q, checkID, r, owners); err != nil {
		return nil, err
	}
	r.Finalise()
	return r, nil
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// ownerIndex maps certificate and key hashes to the CA owner in CCADB.
func ownerIndex(es []ccadb.Entry) map[string]string {
	out := map[string]string{}
	for _, e := range es {
		if e.Owner == "" {
			continue
		}
		out["cert:"+strings.ToLower(e.CertSHA256)] = e.Owner
		if _, ok := out["spki:"+strings.ToLower(e.SPKISHA256)]; !ok {
			out["spki:"+strings.ToLower(e.SPKISHA256)] = e.Owner
		}
	}
	return out
}

func (d *Deps) addEndpoints(ctx context.Context, q *sql.Tx, checkID string, r *report.Report, owners map[string]string) error {
	rows, err := q.QueryContext(ctx, `SELECT id, host, domain, status, COALESCE(class, ''), COALESCE(e_reason, ''), COALESCE(review_reason, ''),
			COALESCE(not_measured_reason, ''), COALESCE(edge, ''), array(SELECT host(x) FROM unnest(addrs) x), paths, fetched
		FROM endpoint WHERE check_id = $1 ORDER BY domain, host`, checkID)
	if err != nil {
		return err
	}
	type ep struct {
		id                                                     int64
		host, domain, status, class, eReason, review, nm, edge string
		addrs                                                  []string
		paths                                                  []byte
		fetched                                                [][]byte
	}
	var eps []ep
	var hashes [][]byte
	for rows.Next() {
		var e ep
		if err := rows.Scan(&e.id, &e.host, &e.domain, &e.status, &e.class, &e.eReason, &e.review, &e.nm, &e.edge, pq.Array(&e.addrs), &e.paths, pq.Array(&e.fetched)); err != nil {
			rows.Close()
			return err
		}
		eps = append(eps, e)
		var pj pathsJSON
		if json.Unmarshal(e.paths, &pj) == nil {
			for _, c := range pj.Chains {
				for _, h := range c.Served {
					if b, err := hex.DecodeString(h); err == nil {
						hashes = append(hashes, b)
					}
				}
				for _, p := range append(c.Now, c.Cutoff...) {
					for _, h := range p {
						if b, err := hex.DecodeString(h); err == nil {
							hashes = append(hashes, b)
						}
					}
				}
			}
		}
	}
	rows.Close()
	certs, err := d.loadCerts(ctx, q, hashes)
	if err != nil {
		return err
	}
	byHex := func(h string) *x509.Certificate {
		b, _ := hex.DecodeString(h)
		return certs[string(b)]
	}
	findings := map[int64][]report.FindingRow{}
	frows, err := q.QueryContext(ctx, `SELECT f.endpoint_id, f.code, f.detail FROM finding f JOIN endpoint e ON e.id = f.endpoint_id WHERE e.check_id = $1`, checkID)
	if err != nil {
		return err
	}
	for frows.Next() {
		var id int64
		var code string
		var detail []byte
		if err := frows.Scan(&id, &code, &detail); err != nil {
			frows.Close()
			return err
		}
		var dm map[string]any
		_ = json.Unmarshal(detail, &dm)
		findings[id] = append(findings[id], report.FormatFinding(code, dm))
	}
	frows.Close()
	groups := map[int64]string{}
	grows, err := q.QueryContext(ctx, `SELECT DISTINCT ON (o.endpoint_id) o.endpoint_id, o.curve_id FROM observation o JOIN endpoint e ON e.id = o.endpoint_id
		WHERE e.check_id = $1 AND o.outcome = 'ok' AND o.curve_id IS NOT NULL ORDER BY o.endpoint_id, (o.probe = 'P1a') DESC, (o.probe = 'P1c') DESC, o.id`, checkID)
	if err != nil {
		return err
	}
	for grows.Next() {
		var id int64
		var curve int
		if err := grows.Scan(&id, &curve); err != nil {
			grows.Close()
			return err
		}
		groups[id] = tlsconfig.GroupName(uint16(curve))
	}
	grows.Close()

	bySupplier := map[string]*report.Supplier{}
	var order []string
	for _, e := range eps {
		sp := bySupplier[e.domain]
		if sp == nil {
			sp = &report.Supplier{Domain: e.domain}
			bySupplier[e.domain] = sp
			order = append(order, e.domain)
		}
		fs := findings[e.id]
		sort.Slice(fs, func(i, j int) bool { return findingRank(fs[i].Code) < findingRank(fs[j].Code) })
		row := report.EndpointRow{Host: e.host, Status: e.status, Edge: e.edge, Addresses: e.addrs, Findings: fs, Group: groups[e.id]}
		switch e.status {
		case classify.StatusMeasured:
			row.Class = e.class
			row.Headline = classify.Headline(classify.Class(e.class[0]))
			row.Wording = classify.Wording(classify.Class(e.class[0]), classify.EReason(e.eReason))
		case classify.StatusReview:
			row.Headline = "Under review"
			row.Wording = "Under review: this endpoint is not classified automatically (" + e.review + "). A person is checking it, and the report will be updated."
		default:
			row.Status = classify.StatusNotMeasured
			row.Headline = "Not measured"
			row.Wording = classify.NotMeasuredText(e.nm)
		}
		var pj pathsJSON
		if e.status != classify.StatusNotMeasured && json.Unmarshal(e.paths, &pj) == nil {
			fetched := map[string]bool{}
			for _, h := range e.fetched {
				fetched[hex.EncodeToString(h)] = true
			}
			app := report.Appendix{Host: e.host}
			for _, c := range pj.Chains {
				if c.Key != pj.Decisive {
					continue
				}
				if len(c.Served) > 0 {
					if leaf := byHex(c.Served[0]); leaf != nil {
						row.CertExpiry = leaf.NotAfter.UTC().Format(time.DateOnly)
					}
				}
				var issuerHex string
				for _, p := range c.Now {
					if len(p) > 1 {
						issuerHex = p[1]
						break
					}
				}
				if issuerHex == "" && len(c.Served) > 1 {
					issuerHex = c.Served[1]
				}
				if issuerHex != "" {
					row.CAOwner = owners["cert:"+issuerHex]
					if row.CAOwner == "" {
						if ic := byHex(issuerHex); ic != nil {
							s := keyclass.SPKISHA256(ic)
							row.CAOwner = owners["spki:"+hex.EncodeToString(s[:])]
						}
					}
				}
				app.Paths = appendixPaths(c, byHex, fetched)
			}
			if len(app.Paths) > 0 {
				r.Appendix = append(r.Appendix, app)
			}
		}
		sp.Endpoints = append(sp.Endpoints, row)
	}
	for _, dom := range order {
		r.Suppliers = append(r.Suppliers, *bySupplier[dom])
	}
	return nil
}

func findingRank(code string) int {
	for i, c := range classify.FindingOrder {
		if c == code {
			return i
		}
	}
	return len(classify.FindingOrder)
}

func appendixPaths(c chainJSON, byHex func(string) *x509.Certificate, fetched map[string]bool) []report.Path {
	label := map[string]string{}
	var order []string
	add := func(p []string, l string) {
		k := strings.Join(p, ",")
		if _, ok := label[k]; !ok {
			order = append(order, k)
			label[k] = l
		} else if label[k] != l {
			label[k] = "valid now and at 15 March 2027"
		}
	}
	for _, p := range c.Now {
		add(p, "valid now; not valid at 15 March 2027")
	}
	for _, p := range c.Cutoff {
		add(p, "valid at 15 March 2027 only")
	}
	if len(order) == 0 && len(c.Served) > 0 {
		order = append(order, strings.Join(c.Served, ","))
		label[order[0]] = "as served (no valid path to the Chrome Root Store)"
	}
	var out []report.Path
	for _, k := range order {
		p := report.Path{Label: label[k]}
		for _, h := range strings.Split(k, ",") {
			cert := byHex(h)
			if cert == nil {
				continue
			}
			p.Certs = append(p.Certs, report.CertLine{Subject: cert.Subject.String(), Issuer: cert.Issuer.String(), KeyClass: keyclass.OfCert(cert),
				NotAfter: cert.NotAfter.UTC().Format(time.DateOnly), SHA256: h, Fetched: fetched[h]})
		}
		out = append(out, p)
	}
	return out
}

// render writes the report files to the reports bucket.
func (d *Deps) render(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	a, err := args[checkArgs](j)
	if err != nil {
		return err
	}
	state, err := lockCheck(ctx, tx, a.CheckID)
	if err != nil || state != StateRendering {
		return err
	}
	r, err := d.BuildReport(ctx, tx, a.CheckID)
	if err != nil {
		return err
	}
	files, err := report.Render(ctx, r, d.PDF)
	if err != nil && d.PDFOptional {
		d.log().Error("PDF failed; delivering HTML, CSV and JSON", "check", a.CheckID, "err", err)
		r.Method.Notes = append(r.Method.Notes, "The PDF could not be produced for this report; the HTML, CSV and JSON files are complete.")
		files, err = report.RenderNoPDF(r)
	}
	if err != nil {
		return err
	}
	put := []struct {
		name, ct string
		b        []byte
	}{{report.NameCSV, "text/csv; charset=utf-8", files.CSV}, {report.NameJSON, "application/json", files.JSON},
		{report.NamePDF, "application/pdf", files.PDF}, {report.NameHTML, "text/html; charset=utf-8", files.HTML},
		{report.NameManifest, "application/json", files.ManifestJSON()}}
	for _, p := range put {
		if p.b == nil {
			continue
		}
		if err := d.Reports.Put(ctx, ReportKey(a.CheckID, p.name), p.ct, p.b); err != nil {
			return err
		}
	}
	mj, _ := json.Marshal(files.Manifest)
	if _, err := tx.ExecContext(ctx, `UPDATE free_check SET manifest = $2 WHERE id = $1`, a.CheckID, mj); err != nil {
		return err
	}
	var rev int
	if err := tx.QueryRowContext(ctx, `SELECT revision FROM free_check WHERE id = $1`, a.CheckID).Scan(&rev); err != nil {
		return err
	}
	_, err = jobq.Insert(ctx, tx, KindDeliver, fmt.Sprintf("%s:r%d", a.CheckID, rev), checkArgs{a.CheckID}, time.Time{})
	return err
}

// deliver emails the report link. While hold_reports is on it waits.
func (d *Deps) deliver(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	a, err := args[checkArgs](j)
	if err != nil {
		return err
	}
	state, err := lockCheck(ctx, tx, a.CheckID)
	if err != nil || state != StateRendering {
		return err
	}
	if hold, err := BoolFlag(ctx, tx, FlagHold); err != nil || hold {
		if err != nil {
			return err
		}
		return jobq.Snooze(5 * time.Minute)
	}
	var email string
	var suppliers, endpoints int
	if err := tx.QueryRowContext(ctx, `SELECT email, (SELECT count(DISTINCT domain) FROM endpoint WHERE check_id = $1), (SELECT count(*) FROM endpoint WHERE check_id = $1)
		FROM free_check WHERE id = $1`, a.CheckID).Scan(&email, &suppliers, &endpoints); err != nil {
		return err
	}
	tok := d.ReportToken(a.CheckID)
	now := d.now()
	if _, err := tx.ExecContext(ctx, `UPDATE free_check SET state = 'delivered', delivered_at = $2, report_hash = $3, report_expires_at = $4 WHERE id = $1`,
		a.CheckID, now, Hash(tok), now.Add(ReportTTL)); err != nil {
		return err
	}
	id, err := d.Mail.Send(ctx, email, report.ReportEmail(d.BaseURL, tok, suppliers, endpoints), map[string]string{"kind": "report"})
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE free_check SET ses_message_id = $2 WHERE id = $1`, a.CheckID, id)
	return err
}

// ---------------------------------------------------------------- failure

func (d *Deps) checkOf(ctx context.Context, j jobq.Job) string {
	var a struct {
		CheckID string `json:"check_id"`
		GroupID int64  `json:"group_id"`
		Key     string `json:"key"`
	}
	_ = json.Unmarshal(j.Args, &a)
	switch {
	case a.CheckID != "":
		return a.CheckID
	case a.GroupID != 0:
		var id string
		_ = d.DB.QueryRowContext(ctx, `SELECT check_id FROM probe_group WHERE id = $1`, a.GroupID).Scan(&id)
		return id
	case a.Key != "":
		_, id, _, _, _ := probemsg.ParseResultKey(a.Key)
		return id
	}
	return ""
}

// onDiscard fails the check a discarded job belonged to and queues the
// apology. A failed send or ingest of one group does not fail the check:
// the deadline classifies whatever arrived.
func (d *Deps) onDiscard(ctx context.Context, j jobq.Job, cause error) {
	if j.Kind == KindSendGroup || j.Kind == KindIngest || j.Kind == KindWatchdog || j.Kind == KindPurge || j.Kind == KindApology || j.Kind == KindCanary {
		return
	}
	id := d.checkOf(ctx, j)
	if id == "" {
		return
	}
	_ = d.Fail(ctx, id, fmt.Sprintf("%s: %v", j.Kind, cause))
}

// Fail marks a working check failed and queues the apology email.
func (d *Deps) Fail(ctx context.Context, id, reason string) error {
	return storeTx(ctx, d.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE free_check SET state = 'failed', failed_at = $2, failed_reason = $3
			WHERE id = $1 AND state IN ('verified','discovering','probing','classifying','rendering')`, id, d.now(), truncate(reason, 1000))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			_, err = jobq.Insert(ctx, tx, KindApology, id, checkArgs{id}, time.Time{})
		}
		return err
	})
}

func storeTx(ctx context.Context, db *sql.DB, f func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		tx.Rollback() //nolint:errcheck
		return err
	}
	return tx.Commit()
}

func (d *Deps) apology(ctx context.Context, tx *sql.Tx, j jobq.Job) error {
	a, err := args[checkArgs](j)
	if err != nil {
		return err
	}
	var email, state string
	err = tx.QueryRowContext(ctx, `SELECT email, state FROM free_check WHERE id = $1`, a.CheckID).Scan(&email, &state)
	if errors.Is(err, sql.ErrNoRows) || state != StateFailed {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = d.Mail.Send(ctx, email, report.ApologyEmail(d.BaseURL), map[string]string{"kind": "apology"})
	return err
}

// ---------------------------------------------------------------- purge

// purge deletes every check 30 days after submission, with its report files,
// transcripts and result objects; certificates unseen for 90 days; and
// expired cache, quota and budget rows (F-8, T-11).
func (d *Deps) purge(ctx context.Context, tx *sql.Tx, _ jobq.Job) error {
	cutoff := d.now().AddDate(0, 0, -RetentionDays)
	rows, err := tx.QueryContext(ctx, `SELECT id FROM free_check WHERE created_at < $1`, cutoff)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		var objs []string
		for _, n := range ReportFiles {
			objs = append(objs, ReportKey(id, n))
		}
		orows, err := tx.QueryContext(ctx, `SELECT o.transcript FROM observation o JOIN endpoint e ON e.id = o.endpoint_id WHERE e.check_id = $1 AND o.transcript IS NOT NULL
			UNION SELECT result_key FROM probe_group WHERE check_id = $1 AND result_key IS NOT NULL`, id)
		if err != nil {
			return err
		}
		var results []string
		for orows.Next() {
			var k string
			if err := orows.Scan(&k); err != nil {
				orows.Close()
				return err
			}
			results = append(results, k)
		}
		orows.Close()
		for _, k := range objs {
			if err := d.Reports.Delete(ctx, k); err != nil {
				return err
			}
		}
		for _, k := range results {
			if err := d.Results.Delete(ctx, k); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM job WHERE args->>'check_id' = $1 AND state IN ('completed','discarded')`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM free_check WHERE id = $1`, id); err != nil {
			return err
		}
	}
	for _, q := range []string{
		`DELETE FROM cert WHERE seen < now() - interval '90 days'`,
		`DELETE FROM ct_cache WHERE expires_at < now()`,
		`DELETE FROM quota WHERE day < (now() AT TIME ZONE 'UTC')::date - 2`,
		`DELETE FROM ct_budget WHERE hour < now() - interval '2 days'`,
		`DELETE FROM job WHERE state IN ('completed','discarded') AND finished_at < now() - interval '30 days'`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	d.log().Info("purge", "checks", len(ids))
	return nil
}

// ---------------------------------------------------------------- lookups

// Status is what the status page shows.
type Status struct {
	ID         string
	State      string
	Created    time.Time
	Verified   sql.NullTime
	Delivered  sql.NullTime
	Lines      int
	Endpoints  int
	Groups     int
	GroupsDone int
	FailedNote string
}

// ErrNotFound means a token matches nothing usable.
var ErrNotFound = errors.New("not found")

// StatusByToken looks a check up by its status token.
func (d *Deps) StatusByToken(ctx context.Context, token string) (Status, error) {
	var s Status
	err := d.DB.QueryRowContext(ctx, `SELECT id, state, created_at, verified_at, delivered_at,
			(SELECT count(*) FROM check_line WHERE check_id = c.id AND kind <> 'rejected'),
			(SELECT count(*) FROM endpoint WHERE check_id = c.id),
			(SELECT count(*) FROM probe_group WHERE check_id = c.id AND kind = 'probe'),
			(SELECT count(*) FROM probe_group WHERE check_id = c.id AND kind = 'probe' AND state IN ('done','abandoned'))
		FROM free_check c WHERE status_hash = $1`, Hash(token)).
		Scan(&s.ID, &s.State, &s.Created, &s.Verified, &s.Delivered, &s.Lines, &s.Endpoints, &s.Groups, &s.GroupsDone)
	if errors.Is(err, sql.ErrNoRows) {
		return s, ErrNotFound
	}
	return s, err
}

// ReportByToken returns the check ID for a report token that is delivered
// and less than seven days old.
func (d *Deps) ReportByToken(ctx context.Context, token string) (string, error) {
	var id string
	err := d.DB.QueryRowContext(ctx, `SELECT id FROM free_check WHERE report_hash = $1 AND state = 'delivered' AND report_expires_at > $2`,
		Hash(token), d.now()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}
