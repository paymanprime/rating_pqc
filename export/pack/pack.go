// Package pack builds the regulator pack (Stage 4 plan, "Regulator pack"):
// as of a chosen date, the method summary, portfolio figures, the triage
// list, open actions and an evidence index, each as PDF, CSV and JSON, with
// the mappings to supervisory texts, under one manifest signed with
// ML-DSA-65 (export/manifest, export/sign).
//
// The pack is built inside the buyer's own transaction (its system
// principal), so row-level security decides what it can hold: only what the
// buyer may see, and nothing of another buyer's.
package pack

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/profileadmin"
	"github.com/paymanprime/rating_pqc/score"
)

//go:embed mappings/*.json clauses/*.json assets/pack.typ
var files embed.FS

// Version names the pack's layout.
const Version = "pqr-regulator-pack/1"

// Parts are the pack's five parts, in order.
var Parts = []string{"method", "portfolio", "triage", "actions", "evidence"}

// Pack is everything the pack's parts are rendered from.
type Pack struct {
	Version     string        `json:"version"`
	Tenant      string        `json:"tenant"`
	TenantName  string        `json:"tenant_name"`
	AsOf        string        `json:"as_of"` // YYYY-MM-DD
	Generated   time.Time     `json:"generated"`
	Method      MethodSummary `json:"method"`
	Portfolio   Portfolio     `json:"portfolio"`
	Triage      []TriageRow   `json:"triage"`
	Actions     []Action      `json:"actions"`
	Evidence    []EvidenceRow `json:"evidence"`
	Mappings    []Mapping     `json:"mappings"`
	ProfileHash string        `json:"profile_hash"`
}

// MethodSummary states the method and profile the ratings used.
type MethodSummary struct {
	Versions []string           `json:"versions"` // methods used by the ratings in the pack
	Profile  string             `json:"profile"`
	Weights  map[string]float64 `json:"weights"`
	Grades   map[string]float64 `json:"grades"`
	Bands    []string           `json:"bands"`
	SigmaR   float64            `json:"sigma_r"`
	Notes    []string           `json:"notes"`
}

// Portfolio is the figures across the buyer's suppliers.
type Portfolio struct {
	Suppliers     int            `json:"suppliers"`
	Rated         int            `json:"rated"`
	ByBand        map[string]int `json:"by_band"`
	ByTriage      map[string]int `json:"by_triage"`
	MeanScore     float64        `json:"mean_score"`
	MeanObserved  float64        `json:"mean_observed"`
	MeanAttested  float64        `json:"mean_attested"`
	MeanCoverage  float64        `json:"mean_coverage"`
	OpenDisputes  int            `json:"open_disputes"`
	VerifiedItems int            `json:"verified_items"`
}

// TriageRow is one supplier's place.
type TriageRow struct {
	Supplier   string  `json:"supplier"`
	Label      string  `json:"label"`
	Band       string  `json:"band"`
	Score      float64 `json:"score"`
	Lo         float64 `json:"lo"`
	Hi         float64 `json:"hi"`
	Observed   float64 `json:"observed"`
	Attested   float64 `json:"attested"`
	Coverage   float64 `json:"coverage"`
	Class      string  `json:"triage_class"`
	Reason     string  `json:"triage_reason"`
	Priority   float64 `json:"priority"`
	RequiredBy string  `json:"required_by"`
	Rated      string  `json:"rated"` // the rating's as-of date
	Method     string  `json:"method"`
}

// Action is one open item for a supplier.
type Action struct {
	Supplier string `json:"supplier"`
	Kind     string `json:"kind"` // finding, dispute, campaign, challenge
	Ref      string `json:"ref"`
	Detail   string `json:"detail"`
	Since    string `json:"since"`
}

// EvidenceRow is one piece of evidence behind a rating.
type EvidenceRow struct {
	Supplier string `json:"supplier"`
	Item     string `json:"item"` // question or endpoint
	Kind     string `json:"kind"` // answer, verification, handshake, document
	Grade    string `json:"grade"`
	Source   string `json:"source"`
	Detail   string `json:"detail"`
	Date     string `json:"date"`
	SHA256   string `json:"sha256,omitempty"`
}

// Mapping says where in the pack a supervisor finds the evidence for a
// requirement. It never claims compliance.
type Mapping struct {
	ID           string        `json:"id"`
	Title        string        `json:"title"`
	Version      string        `json:"version"`
	Status       string        `json:"status"`
	Source       string        `json:"source"`
	Notice       string        `json:"notice"`
	Requirements []Requirement `json:"requirements"`
}

// Requirement is one mapped provision.
type Requirement struct {
	Ref   string   `json:"ref"`
	Topic string   `json:"topic"`
	Parts []string `json:"parts"`
	Note  string   `json:"note"`
}

// LoadMappings reads the versioned mappings shipped with this build.
func LoadMappings() ([]Mapping, error) {
	ents, err := fs.Glob(files, "mappings/*.json")
	if err != nil {
		return nil, err
	}
	sort.Strings(ents)
	var out []Mapping
	for _, e := range ents {
		b, err := files.ReadFile(e)
		if err != nil {
			return nil, err
		}
		var m Mapping
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(&m); err != nil {
			return nil, fmt.Errorf("%s: %w", e, err)
		}
		for _, r := range m.Requirements {
			for _, p := range r.Parts {
				if !contains(Parts, p) {
					return nil, fmt.Errorf("%s: %s maps to an unknown part %q", e, r.Ref, p)
				}
			}
		}
		out = append(out, m)
	}
	return out, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func day(t sql.NullTime) string {
	if !t.Valid {
		return ""
	}
	return t.Time.UTC().Format("2006-01-02")
}

// Build reads the pack's content as of the end of asOf (UTC), in the
// buyer's transaction.
func Build(ctx context.Context, tx *sql.Tx, tenant string, asOf time.Time, now time.Time, bank *evidence.Bank) (*Pack, error) {
	end := time.Date(asOf.Year(), asOf.Month(), asOf.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1)
	p := &Pack{Version: Version, Tenant: tenant, AsOf: end.AddDate(0, 0, -1).Format("2006-01-02"), Generated: now.UTC().Truncate(time.Second),
		Portfolio: Portfolio{ByBand: map[string]int{}, ByTriage: map[string]int{}}}
	var profile string
	if err := tx.QueryRowContext(ctx, `SELECT name, profile FROM pqr.tenant WHERE id = $1`, tenant).Scan(&p.TenantName, &profile); err != nil {
		return nil, err
	}
	prof, err := profileadmin.Load(ctx, tx, tenant, profile)
	if err != nil {
		return nil, err
	}
	p.ProfileHash = prof.Hash()
	// The suppliers on the list, and each one's latest rating as of the date.
	rs, err := tx.QueryContext(ctx, `SELECT s.id::text, s.name, ts.label, ts.required_by, r.band, r.score::float8, r.lo::float8, r.hi::float8,
		coalesce(r.observed_part, 0), coalesce(r.attested_part, 0), r.coverage::float8, r.triage_class, r.triage_reason, r.priority::float8,
		r.as_of, r.method, r.profile, r.findings
		FROM pqr.tenant_supplier ts JOIN pqr.supplier s ON s.id = ts.supplier_id
		LEFT JOIN LATERAL (SELECT * FROM pqr.rating x WHERE x.tenant_id = ts.tenant_id AND x.supplier_id = ts.supplier_id AND x.as_of < $2
		  ORDER BY x.as_of DESC, x.computed_at DESC LIMIT 1) r ON true
		WHERE ts.tenant_id = $1 ORDER BY s.name, s.id`, tenant, end)
	if err != nil {
		return nil, err
	}
	type sup struct{ id, name string }
	var sups []sup
	methods := map[string]bool{}
	var sumScore, sumObs, sumAtt, sumCov float64
	for rs.Next() {
		var id, name, label string
		var req, rated sql.NullTime
		var band, class, reason, method, prof sql.NullString
		var sc, lo, hi, obs, att, cov, prio sql.NullFloat64
		var findings []byte
		if err := rs.Scan(&id, &name, &label, &req, &band, &sc, &lo, &hi, &obs, &att, &cov, &class, &reason, &prio, &rated, &method, &prof, &findings); err != nil {
			rs.Close()
			return nil, err
		}
		sups = append(sups, sup{id, name})
		p.Portfolio.Suppliers++
		if !band.Valid {
			p.Triage = append(p.Triage, TriageRow{Supplier: name, Label: label, RequiredBy: day(req), Class: "unrated"})
			continue
		}
		p.Portfolio.Rated++
		p.Portfolio.ByBand[band.String]++
		p.Portfolio.ByTriage[class.String]++
		sumScore, sumObs, sumAtt, sumCov = sumScore+sc.Float64, sumObs+obs.Float64, sumAtt+att.Float64, sumCov+cov.Float64
		methods[method.String] = true
		p.Triage = append(p.Triage, TriageRow{Supplier: name, Label: label, Band: band.String, Score: round2(sc.Float64), Lo: round2(lo.Float64),
			Hi: round2(hi.Float64), Observed: round2(obs.Float64), Attested: round2(att.Float64), Coverage: round2(cov.Float64), Class: class.String,
			Reason: reason.String, Priority: round2(prio.Float64), RequiredBy: day(req), Rated: day(rated), Method: method.String})
		var fs []score.Finding
		_ = json.Unmarshal(findings, &fs)
		for _, f := range fs {
			p.Actions = append(p.Actions, Action{Supplier: name, Kind: "finding", Ref: f.Ref, Detail: strings.TrimSpace(f.Code + " " + f.Detail), Since: day(rated)})
		}
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return nil, err
	}
	if n := float64(p.Portfolio.Rated); n > 0 {
		p.Portfolio.MeanScore, p.Portfolio.MeanObserved = round2(sumScore/n), round2(sumObs/n)
		p.Portfolio.MeanAttested, p.Portfolio.MeanCoverage = round2(sumAtt/n), round2(sumCov/n)
	}
	sort.SliceStable(p.Triage, func(i, j int) bool { return p.Triage[i].Priority > p.Triage[j].Priority })
	// Open actions beyond findings: disputes, unanswered campaigns, open challenges.
	names := map[string]string{}
	for _, s := range sups {
		names[s.id] = s.name
	}
	q := func(query string, f func(r *sql.Rows) error, args ...any) error {
		rs, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			if err := f(rs); err != nil {
				return err
			}
		}
		return rs.Err()
	}
	err = q(`SELECT supplier_id::text, finding, state, opened_at FROM pqr.dispute WHERE opened_at < $1 AND (closed_at IS NULL OR closed_at >= $1)
		ORDER BY opened_at`, func(r *sql.Rows) error {
		var s, finding, state string
		var at sql.NullTime
		if err := r.Scan(&s, &finding, &state, &at); err != nil {
			return err
		}
		if n, ok := names[s]; ok {
			p.Portfolio.OpenDisputes++
			p.Actions = append(p.Actions, Action{Supplier: n, Kind: "dispute", Ref: state, Detail: finding, Since: day(at)})
		}
		return nil
	}, end)
	if err != nil {
		return nil, err
	}
	err = q(`SELECT supplier_id::text, sent_at FROM pqr.campaign WHERE tenant_id = $1 AND sent_at < $2 AND cancelled_at IS NULL
		AND (submitted_at IS NULL OR submitted_at >= $2) ORDER BY sent_at`, func(r *sql.Rows) error {
		var s string
		var at sql.NullTime
		if err := r.Scan(&s, &at); err != nil {
			return err
		}
		if n, ok := names[s]; ok {
			p.Actions = append(p.Actions, Action{Supplier: n, Kind: "campaign", Ref: "evidence request", Detail: "no answers submitted yet", Since: day(at)})
		}
		return nil
	}, tenant, end)
	if err != nil {
		return nil, err
	}
	err = q(`SELECT supplier_id::text, endpoint, protocol, issued_at FROM pqr.challenge WHERE tenant_id = $1 AND issued_at < $2
		AND used_at IS NULL AND expires_at >= $2 ORDER BY issued_at`, func(r *sql.Rows) error {
		var s, ep, proto string
		var at sql.NullTime
		if err := r.Scan(&s, &ep, &proto, &at); err != nil {
			return err
		}
		if n, ok := names[s]; ok {
			p.Actions = append(p.Actions, Action{Supplier: n, Kind: "challenge", Ref: ep + "/" + proto, Detail: "signed-handshake challenge not yet answered", Since: day(at)})
		}
		return nil
	}, tenant, end)
	if err != nil {
		return nil, err
	}
	// The evidence index: graded answers released to the buyer, verifier
	// results, signed handshakes and released documents, as of the date.
	err = q(`SELECT a.supplier_id::text, a.question_id, g.grade, g.rubric::float8, g.source, coalesce(g.verifier, coalesce(g.assessor, '')), g.graded_at
		FROM pqr.answer a JOIN LATERAL (SELECT * FROM pqr.grade_queue x WHERE x.answer_id = a.id AND x.state IN ('graded', 'superseded')
		  AND x.graded_at < $1 ORDER BY x.graded_at DESC LIMIT 1) g ON true
		WHERE a.status = 'submitted' ORDER BY a.supplier_id, a.question_id`, func(r *sql.Rows) error {
		var s, qid, source, by string
		var grade sql.NullInt64
		var rubric sql.NullFloat64
		var at sql.NullTime
		if err := r.Scan(&s, &qid, &grade, &rubric, &source, &by, &at); err != nil {
			return err
		}
		if n, ok := names[s]; ok && grade.Valid {
			detail := fmt.Sprintf("rubric %g", rubric.Float64)
			if q, ok := bank.Get(qid); ok {
				detail += "; " + q.Topic
			}
			src := map[string]string{"signer": "graded by the signer", "verifier": "verified: " + by, "assessor": "independent assessment: " + by}[source]
			p.Evidence = append(p.Evidence, EvidenceRow{Supplier: n, Item: qid, Kind: "answer", Grade: "E" + strconv.FormatInt(grade.Int64, 10),
				Source: src, Detail: detail, Date: day(at)})
			if source == "verifier" || source == "assessor" {
				p.Portfolio.VerifiedItems++
			}
		}
		return nil
	}, end)
	if err != nil {
		return nil, err
	}
	err = q(`SELECT supplier_id::text, question_id, kind, verifier, passed, summary, created_at FROM pqr.verification WHERE created_at < $1
		ORDER BY supplier_id, created_at`, func(r *sql.Rows) error {
		var s, qid, kind, verifier, summary string
		var passed bool
		var at sql.NullTime
		if err := r.Scan(&s, &qid, &kind, &verifier, &passed, &summary, &at); err != nil {
			return err
		}
		if n, ok := names[s]; ok {
			res := "not verified"
			if passed {
				res = "passed"
			}
			p.Evidence = append(p.Evidence, EvidenceRow{Supplier: n, Item: qid, Kind: "verification", Source: verifier, Detail: res + ": " + summary, Date: day(at)})
		}
		return nil
	}, end)
	if err != nil {
		return nil, err
	}
	err = q(`SELECT supplier_id::text, endpoint, protocol, coalesce(kex, ''), passed, checked_at, record_sha256 FROM pqr.handshake_evidence
		WHERE checked_at < $1 AND passed ORDER BY supplier_id, checked_at`, func(r *sql.Rows) error {
		var s, ep, proto, kex, sum string
		var passed bool
		var at sql.NullTime
		if err := r.Scan(&s, &ep, &proto, &kex, &passed, &at, &sum); err != nil {
			return err
		}
		if n, ok := names[s]; ok {
			p.Evidence = append(p.Evidence, EvidenceRow{Supplier: n, Item: ep + "/" + proto, Kind: "handshake", Grade: "E4", Source: "signed handshake",
				Detail: kex + "; capability on this endpoint at this time", Date: day(at), SHA256: sum})
		}
		return nil
	}, end)
	if err != nil {
		return nil, err
	}
	err = q(`SELECT a.supplier_id::text, a.filename, coalesce(a.sha256, ''), a.converted_at FROM pqr.artefact a
		WHERE a.state = 'converted' AND a.converted_at < $1 ORDER BY a.supplier_id, a.filename`, func(r *sql.Rows) error {
		var s, name, sum string
		var at sql.NullTime
		if err := r.Scan(&s, &name, &sum, &at); err != nil {
			return err
		}
		if n, ok := names[s]; ok {
			p.Evidence = append(p.Evidence, EvidenceRow{Supplier: n, Item: name, Kind: "document", Source: "released by the supplier", Date: day(at), SHA256: sum})
		}
		return nil
	}, end)
	if err != nil {
		return nil, err
	}
	// The method and profile.
	for v := range methods {
		p.Method.Versions = append(p.Method.Versions, v)
	}
	sort.Strings(p.Method.Versions)
	m := score.Method09()
	if len(p.Method.Versions) > 0 {
		if mm, err := score.LookupMethod(p.Method.Versions[len(p.Method.Versions)-1]); err == nil {
			m = mm
		}
	}
	p.Method.Profile = prof.Name + "@" + prof.Version
	p.Method.Weights = map[string]float64{}
	for d := 1; d <= 6; d++ {
		p.Method.Weights[fmt.Sprintf("D%d", d)] = m.W[d]
	}
	p.Method.Grades = map[string]float64{"E0": m.G[0], "E1": m.G[1], "E2": m.G[2], "E3": m.G[3], "E4": m.G[4]}
	for _, b := range m.Bands {
		if b.Min > -1 {
			p.Method.Bands = append(p.Method.Bands, fmt.Sprintf("%s from %g", b.Name, b.Min))
		} else {
			p.Method.Bands = append(p.Method.Bands, b.Name+" below")
		}
	}
	p.Method.SigmaR = m.SigmaR
	p.Method.Notes = []string{
		"Scores are a pure function of a stored snapshot, a named profile and a named method version; each rating can be recomputed bit for bit.",
		"Bands follow the lower bound of an 80% bootstrap interval.",
		"Observed: what our probes measured. Attested: the supplier's answers, weighted by their evidence grade.",
		"E3 is awarded only by deterministic verifiers; E4 only by a verifier that reproduces a result (a signed handshake) or a named independent assessor.",
		"A signed handshake proves capability on an endpoint at the time of the challenge, not that every client gets it.",
	}
	if m.DiscoveredOmega > 0 {
		p.Method.Notes = append(p.Method.Notes, fmt.Sprintf("An endpoint found by discovery weighs at most %g until the buyer confirms its role.", m.DiscoveredOmega))
	}
	if p.Mappings, err = LoadMappings(); err != nil {
		return nil, err
	}
	return p, nil
}

func round2(x float64) float64 {
	return float64(int64(x*100+0.5*sign(x))) / 100
}

func sign(x float64) float64 {
	if x < 0 {
		return -1
	}
	return 1
}

// CSV renders one part as CSV, a header row first.
func (p *Pack) CSV(part string) ([]byte, error) {
	var rows [][]string
	switch part {
	case "method":
		rows = [][]string{{"field", "value"}, {"methods", strings.Join(p.Method.Versions, " ")}, {"profile", p.Method.Profile},
			{"profile_sha256", p.ProfileHash}, {"sigma_r", fmtF(p.Method.SigmaR)}}
		for _, k := range sortedKeys(p.Method.Weights) {
			rows = append(rows, []string{"weight " + k, fmtF(p.Method.Weights[k])})
		}
		for _, k := range sortedKeys(p.Method.Grades) {
			rows = append(rows, []string{"grade " + k, fmtF(p.Method.Grades[k])})
		}
		for _, b := range p.Method.Bands {
			rows = append(rows, []string{"band", b})
		}
		for _, n := range p.Method.Notes {
			rows = append(rows, []string{"note", n})
		}
	case "portfolio":
		f := p.Portfolio
		rows = [][]string{{"figure", "value"}, {"suppliers", strconv.Itoa(f.Suppliers)}, {"rated", strconv.Itoa(f.Rated)},
			{"mean score", fmtF(f.MeanScore)}, {"mean observed part", fmtF(f.MeanObserved)}, {"mean attested part", fmtF(f.MeanAttested)},
			{"mean coverage", fmtF(f.MeanCoverage)}, {"open disputes", strconv.Itoa(f.OpenDisputes)}, {"verified or assessed items", strconv.Itoa(f.VerifiedItems)}}
		for _, k := range sortedKeysI(f.ByBand) {
			rows = append(rows, []string{"band " + k, strconv.Itoa(f.ByBand[k])})
		}
		for _, k := range sortedKeysI(f.ByTriage) {
			rows = append(rows, []string{"triage " + k, strconv.Itoa(f.ByTriage[k])})
		}
	case "triage":
		rows = [][]string{{"supplier", "label", "band", "score", "lo", "hi", "observed", "attested", "coverage", "triage_class", "triage_reason", "priority", "required_by", "rated", "method"}}
		for _, t := range p.Triage {
			rows = append(rows, []string{t.Supplier, t.Label, t.Band, fmtF(t.Score), fmtF(t.Lo), fmtF(t.Hi), fmtF(t.Observed), fmtF(t.Attested),
				fmtF(t.Coverage), t.Class, t.Reason, fmtF(t.Priority), t.RequiredBy, t.Rated, t.Method})
		}
	case "actions":
		rows = [][]string{{"supplier", "kind", "ref", "detail", "since"}}
		for _, a := range p.Actions {
			rows = append(rows, []string{a.Supplier, a.Kind, a.Ref, a.Detail, a.Since})
		}
	case "evidence":
		rows = [][]string{{"supplier", "item", "kind", "grade", "source", "detail", "date", "sha256"}}
		for _, e := range p.Evidence {
			rows = append(rows, []string{e.Supplier, e.Item, e.Kind, e.Grade, e.Source, e.Detail, e.Date, e.SHA256})
		}
	default:
		return nil, fmt.Errorf("pack: no part %q", part)
	}
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	for _, r := range rows {
		for i, c := range r {
			r[i] = safeCell(c)
		}
		if err := w.Write(r); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

// safeCell keeps a spreadsheet from reading a cell as a formula.
func safeCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		if _, err := strconv.ParseFloat(s, 64); err != nil {
			return "'" + s
		}
	}
	return s
}

func fmtF(x float64) string { return strconv.FormatFloat(x, 'f', -1, 64) }

func sortedKeys(m map[string]float64) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedKeysI(m map[string]int) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// JSON renders one part as JSON, with the pack's header.
func (p *Pack) JSON(part string) ([]byte, error) {
	head := map[string]any{"version": p.Version, "tenant": p.Tenant, "tenant_name": p.TenantName, "as_of": p.AsOf, "generated": p.Generated, "part": part}
	switch part {
	case "method":
		head["method"], head["profile_sha256"] = p.Method, p.ProfileHash
	case "portfolio":
		head["portfolio"] = p.Portfolio
	case "triage":
		head["triage"] = p.Triage
	case "actions":
		head["actions"] = p.Actions
	case "evidence":
		head["evidence"] = p.Evidence
	default:
		return nil, fmt.Errorf("pack: no part %q", part)
	}
	return json.MarshalIndent(head, "", " ")
}

// Template is the Typst source every part's PDF is rendered with.
func Template() []byte {
	b, _ := files.ReadFile("assets/pack.typ")
	return b
}

// Name is a part's path in the pack.
func Name(part, ext string) string { return path.Join(part, part+"."+ext) }
