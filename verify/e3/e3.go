// Package e3 runs the deterministic verifiers on a supplier's structured
// evidence and applies their grades (Stage 4 plan, "Machine-verified
// evidence (E3)" and "How evidence reaches a grade"):
//
//	L1          a CBOM (CycloneDX 1.6 or 1.7)        verify/cbom
//	L3, A5      a configuration export               verify/config
//	X1, I3      a CMVP certificate number            verify/cmvp
//
// (X2's E4 by a named assessor is recorded by the signer: verify/pqcmm.)
//
// Each run is stored as a verification. A passing one becomes a grade by
// pqr.grade_verified: the signer must confirm it if it would move any
// buyer's band, and reviews a 10% sample of the rest after the fact. A
// contradiction is recorded for C to resolve, as the method's contradiction
// rule requires. Only endpoints discovered for the supplier are compared,
// never one a buyer declared privately, so a verification shown to one buyer
// cannot reveal another buyer's endpoints.
package e3

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/convert"
	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/tenancy"
	"github.com/paymanprime/rating_pqc/verify/cbom"
	"github.com/paymanprime/rating_pqc/verify/cmvp"
	"github.com/paymanprime/rating_pqc/verify/config"
)

// Verifiers maps a bank item to the verifier that reads its evidence.
var Verifiers = map[string]string{"L1": "cbom", "L3": "config", "A5": "config", "X1": "cmvp", "I3": "cmvp"}

// Grade is what a passing verifier awards.
const Grade = 3

// SampleRate is the share of applied grades the signer reviews afterwards.
const SampleRate = 0.10

// CacheFor is how long a fetched certificate page is used before it is
// fetched again; the weekly re-check refreshes the ones in use.
const CacheFor = 7 * 24 * time.Hour

// WaitFor is how long an export waits for the observations it is compared
// with before it is judged without them.
const WaitFor = 14 * 24 * time.Hour

// Service runs verifiers.
type Service struct {
	DB *sql.DB
	// Get reads the converted bucket (convert.StructuredKey).
	Get  func(ctx context.Context, key string) ([]byte, error)
	CMVP *cmvp.Client
	// Moves reports whether a grade would move any buyer's band (ratings.Deps.Impact).
	Moves func(ctx context.Context, queueID string, rubric float64, grade int) (bool, error)
	// Sample picks the signer's review sample; default: SampleRate at random.
	Sample  func() bool
	Rescore func(ctx context.Context, tx *sql.Tx, supplier string) error
	Now     func() time.Time
	Log     *slog.Logger
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func (s *Service) sample() bool {
	if s.Sample != nil {
		return s.Sample()
	}
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return true // when in doubt, the signer looks
	}
	return float64(int(b[0])<<8|int(b[1])) < SampleRate*65536
}

// Outcome is what one run did.
type Outcome struct {
	Verification string
	Kind         string
	Passed       bool
	Queue        string // the grade's queue item
	Confirm      bool   // the grade moves a band: the signer confirms it
	Sample       bool   // applied, and in the signer's review sample
	Waiting      bool   // no observation to compare with yet
	Skipped      string // why nothing ran
}

// ErrWaiting means the export waits for observations; try again later.
var ErrWaiting = errors.New("e3: waiting for observations")

type answer struct {
	id, supplier, question, body, status string
	submitted                            sql.NullTime
	artefact, artState, artType, artSHA  sql.NullString
}

type run struct {
	kind, verifier, inputSHA, endpoint, summary string
	passed                                      bool
	rubric                                      float64
	findings                                    any
	contradictions                              []string
	cert                                        int
}

// Verify runs the verifier for one submitted answer.
func (s *Service) Verify(ctx context.Context, answerID string) (*Outcome, error) {
	var a answer
	err := tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT a.id::text, a.supplier_id::text, a.question_id, a.body, a.status, a.submitted_at,
			a.artefact_id::text, f.state, f.detected_type, f.sha256
			FROM pqr.answer a LEFT JOIN pqr.artefact f ON f.id = a.artefact_id WHERE a.id = $1`, answerID).
			Scan(&a.id, &a.supplier, &a.question, &a.body, &a.status, &a.submitted, &a.artefact, &a.artState, &a.artType, &a.artSHA)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return &Outcome{Skipped: "no such answer"}, nil
	}
	if err != nil {
		return nil, err
	}
	kind, ok := Verifiers[a.question]
	switch {
	case !ok:
		return &Outcome{Skipped: "no verifier for " + a.question}, nil
	case a.status != "submitted":
		return &Outcome{Kind: kind, Skipped: "not submitted"}, nil
	}
	var r *run
	switch kind {
	case "cbom", "config":
		if !a.artefact.Valid {
			return &Outcome{Kind: kind, Skipped: "no upload"}, nil
		}
		if a.artState.String != "converted" || (a.artType.String != convert.JSON && a.artType.String != convert.Text) {
			return &Outcome{Kind: kind, Skipped: "the upload is not a converted text or JSON file"}, nil
		}
		raw, err := s.Get(ctx, convert.StructuredKey(a.artefact.String))
		if err != nil {
			return nil, fmt.Errorf("e3: read %s: %w", a.artefact.String, err)
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != a.artSHA.String {
			return nil, fmt.Errorf("e3: upload %s does not match its recorded SHA-256", a.artefact.String)
		}
		if kind == "cbom" {
			r, err = s.runCBOM(ctx, a, raw)
		} else {
			r, err = s.runConfig(ctx, a, raw)
		}
		if errors.Is(err, ErrWaiting) {
			if a.submitted.Valid && s.now().Sub(a.submitted.Time) < WaitFor {
				return &Outcome{Kind: kind, Waiting: true}, ErrWaiting
			}
			r, err = unobserved(), nil
		}
		if err != nil {
			return nil, err
		}
		r.inputSHA = a.artSHA.String
	case "cmvp":
		r, err = s.runCMVP(ctx, a)
		if err != nil {
			return nil, err
		}
	}
	r.kind = kind
	return s.apply(ctx, a, r)
}

// done reports a verification of the same input by the same verifier: a
// repeated job does nothing.
func done(ctx context.Context, tx *sql.Tx, a answer, r *run) (string, bool, error) {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT id::text FROM pqr.verification WHERE answer_id = $1 AND verifier = $2 AND input_sha256 = $3
		ORDER BY created_at DESC LIMIT 1`, a.id, r.verifier, r.inputSHA).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return id, err == nil, err
}

func (s *Service) apply(ctx context.Context, a answer, r *run) (*Outcome, error) {
	out := &Outcome{Kind: r.kind, Passed: r.passed}
	findings, err := json.Marshal(r.findings)
	if err != nil {
		return nil, err
	}
	var rubric, grade any
	if r.passed {
		rubric, grade = r.rubric, Grade
	}
	var cert any
	if r.cert > 0 {
		cert = r.cert
	}
	var endpoint any
	if r.endpoint != "" {
		endpoint = r.endpoint
	}
	repeat := false
	err = tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		id, seen, err := done(ctx, tx, a, r)
		if err != nil || seen {
			out.Verification, repeat = id, seen
			return err
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO pqr.verification (supplier_id, artefact_id, answer_id, question_id, kind, verifier,
			input_sha256, passed, grade, rubric, contradictions, findings, summary, endpoint, cmvp_cert)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id::text`,
			a.supplier, a.artefact, a.id, a.question, r.kind, r.verifier, r.inputSHA, r.passed, grade, rubric,
			len(r.contradictions), findings, r.summary, endpoint, cert).Scan(&out.Verification); err != nil {
			return err
		}
		for _, c := range r.contradictions {
			// The method's contradiction rule: C resolves it, the rating applies the factor meanwhile.
			if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.contradiction (supplier_id, answer_id, question_id, observed, claimed)
				VALUES ($1, $2, $3, $4, $5)`, a.supplier, a.id, a.question, truncate(c, 2000), "verifier "+r.verifier+": "+truncate(r.summary, 500)); err != nil {
				return err
			}
		}
		if !r.passed {
			if len(r.contradictions) > 0 && s.Rescore != nil {
				return s.Rescore(ctx, tx, a.supplier)
			}
			return nil
		}
		return tx.QueryRowContext(ctx, `SELECT pqr.grade_verified($1, true, false)::text`, out.Verification).Scan(&out.Queue)
	})
	if err != nil || repeat || !r.passed {
		if repeat {
			out.Skipped = "verified already"
		}
		return out, err
	}
	moves := true // without a way to tell, the signer confirms
	if s.Moves != nil {
		if moves, err = s.Moves(ctx, out.Queue, r.rubric, Grade); err != nil {
			return nil, err
		}
	}
	if moves {
		out.Confirm = true
		s.log().Info("verified grade waits for the signer: it moves a band", "verification", out.Verification, "queue", out.Queue)
		return out, nil
	}
	out.Sample = s.sample()
	err = tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT pqr.grade_verified($1, false, $2)::text`, out.Verification, out.Sample).Scan(&out.Queue); err != nil {
			return err
		}
		if s.Rescore != nil {
			return s.Rescore(ctx, tx, a.supplier)
		}
		return nil
	})
	return out, err
}

// ---------------------------------------------------------------- observations

type observed struct {
	host     string
	port     int
	protocol string
	obs      *monitor.Obs // nil: not observed yet
}

func (o observed) endpoint() string { return o.host + ":" + strconv.Itoa(o.port) }

// observations reads each of the supplier's discovered TLS and SSH
// endpoints (never a buyer's privately declared one), with its confirmed
// observation if there is one.
func (s *Service) observations(ctx context.Context, supplier string) ([]observed, error) {
	var out []observed
	err := tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT DISTINCT e.host, e.port, e.protocol, os.majority
			FROM pqr.endpoint e LEFT JOIN pqr.target t ON t.host = e.host AND t.port = e.port AND t.protocol = e.protocol
			LEFT JOIN pqr.observation_state os ON os.target_id = t.id
			WHERE e.supplier_id = $1 AND e.tenant_id IS NULL AND e.removed_at IS NULL AND e.protocol IN ('tls', 'ssh')
			ORDER BY e.host, e.port, e.protocol`, supplier)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var o observed
			var maj []byte
			if err := rs.Scan(&o.host, &o.port, &o.protocol, &maj); err != nil {
				return err
			}
			if len(maj) > 0 {
				var ob monitor.Obs
				if err := json.Unmarshal(maj, &ob); err != nil {
					return err
				}
				if !monitor.Failed(ob.Class) && ob.KEX != nil {
					o.obs = &ob
				}
			}
			out = append(out, o)
		}
		return rs.Err()
	})
	return out, err
}

// stringMap reads a facts entry that is a map of strings.
func stringMap(v any) map[string]string {
	out := map[string]string{}
	if m, ok := v.(map[string]any); ok {
		for k, x := range m {
			if s, ok := x.(string); ok {
				out[k] = s
			}
		}
	}
	return out
}

func stringList(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, x := range l {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// ---------------------------------------------------------------- the verifiers

func (s *Service) runCBOM(ctx context.Context, a answer, raw []byte) (*run, error) {
	obs, err := s.observations(ctx, a.supplier)
	if err != nil {
		return nil, err
	}
	var in []cbom.Observed
	for _, o := range obs {
		if o.obs == nil {
			continue
		}
		c := cbom.Observed{Endpoint: o.endpoint(), Protocol: o.protocol}
		if o.protocol == "ssh" {
			c.Groups = o.obs.KEX.Offered
		} else {
			for g, sup := range stringMap(o.obs.Facts["p2"]) {
				if sup == "supported" {
					c.Groups = append(c.Groups, g)
				}
			}
			if len(c.Groups) == 0 && o.obs.KEX.Group != "" {
				c.Groups = []string{o.obs.KEX.Group}
			}
			sort.Strings(c.Groups)
			c.CertSHA256 = stringList(o.obs.Facts["chain_sha256"])
		}
		in = append(in, c)
	}
	r := &run{verifier: "cbom/1"}
	res, err := cbom.Verify(raw, in)
	if err != nil {
		r.summary, r.findings = "not a CycloneDX 1.6 or 1.7 document: "+err.Error(), []cbom.Finding{{Kind: "problem", Detail: err.Error()}}
		return r, nil
	}
	r.passed, r.findings, r.rubric = res.E3, res.Findings, 1
	r.endpoint = strings.Join(res.Matched, ",")
	n := map[string]int{}
	for _, f := range res.Findings {
		n[f.Kind]++
		if f.Kind == "contradiction" {
			r.contradictions = append(r.contradictions, f.Endpoint+": "+f.Detail)
		}
	}
	r.summary = fmt.Sprintf("CycloneDX %s, %s %s: %d of %d observed endpoints described; %d contradictions, %d omissions, %d problems, %d schema errors",
		res.Spec, res.Product, res.Version, len(res.Matched), len(in), n["contradiction"], n["omission"], n["problem"], n["schema"])
	return r, nil
}

// pick finds the observed endpoint an export describes.
func pick(obs []observed, e *config.Export) (*observed, string) {
	var same []observed
	for _, o := range obs {
		if o.protocol == e.Protocol {
			same = append(same, o)
		}
	}
	if e.Endpoint != "" {
		for i := range same {
			if same[i].endpoint() == e.Endpoint {
				return &same[i], ""
			}
		}
		return nil, "the export names " + e.Endpoint + ", which is not one of your endpoints we know"
	}
	if len(same) == 1 {
		return &same[0], ""
	}
	if len(same) == 0 {
		return nil, ""
	}
	return nil, "you have more than one " + e.Protocol + " endpoint: name the one the export describes with a line \"# pqr:endpoint host:port\""
}

func (s *Service) runConfig(ctx context.Context, a answer, raw []byte) (*run, error) {
	r := &run{verifier: config.Verifier}
	e, err := config.ParseExport(string(raw))
	if err != nil {
		r.summary, r.findings = "the export cannot be read: "+err.Error(), []config.Finding{{Kind: "problem", Detail: err.Error()}}
		return r, nil
	}
	obs, err := s.observations(ctx, a.supplier)
	if err != nil {
		return nil, err
	}
	o, why := pick(obs, e)
	if why != "" {
		r.summary, r.findings = why, []config.Finding{{Kind: "problem", Detail: why}}
		return r, nil
	}
	if o == nil || o.obs == nil {
		return nil, ErrWaiting
	}
	e.Endpoint = o.endpoint()
	var res config.Result
	if e.Protocol == "tls" {
		p4 := stringMap(o.obs.Facts["p4"])
		if len(p4) == 0 {
			return nil, ErrWaiting
		}
		res = config.VerifyTLS(e, config.TLSObserved{P4: p4, P2: stringMap(o.obs.Facts["p2"])})
	} else {
		res = config.VerifySSH(e, o.obs.KEX.Offered)
	}
	return configRun(r, a, e, res), nil
}

// unobserved judges an export that waited WaitFor without an observation:
// it cannot be verified.
func unobserved() *run {
	r := &run{verifier: config.Verifier, summary: "no observation of the endpoint to compare the export with"}
	r.findings = []config.Finding{{Kind: "problem", Detail: r.summary}}
	return r
}

// hybrid reports whether a verified configuration offers post-quantum key
// establishment, for A5's rubric.
func hybrid(e *config.Export, res config.Result) bool {
	if e.Protocol == "ssh" {
		return strings.Contains(res.Predicted, "mlkem768x25519") || strings.Contains(res.Predicted, "sntrup761x25519")
	}
	return res.Predicted != "" && res.Predicted != "no-hybrid" && res.Predicted != "inconclusive"
}

func configRun(r *run, a answer, e *config.Export, res config.Result) *run {
	r.passed, r.findings, r.endpoint = res.E3, res.Findings, res.Endpoint
	r.rubric = 1
	if a.question == "A5" && !hybrid(e, res) {
		r.rubric = 0 // verified: no post-quantum setting is offered
	}
	for _, f := range res.Findings {
		if f.Kind == "contradiction" {
			r.contradictions = append(r.contradictions, res.Endpoint+": "+f.Detail)
		}
	}
	what := "predicts P4 class " + res.Predicted
	if e.Protocol == "ssh" {
		what = "gives the offer " + res.Predicted
	}
	verdict := "agrees with what we observe"
	if !res.E3 {
		verdict = fmt.Sprintf("does not earn E3 (%d contradictions)", res.Contradictions())
	}
	r.summary = fmt.Sprintf("%s export for %s %s; it %s", e.Source, res.Endpoint, what, verdict)
	return r
}

// certificate reads a certificate from the cache, fetching it from NIST when
// it is missing or older than CacheFor.
func (s *Service) certificate(ctx context.Context, n int, fresh bool) (*cmvp.Cert, []string, error) {
	var c cmvp.Cert
	var algs pq.StringArray
	var sunset sql.NullTime
	var fetched time.Time
	err := tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT cert, status, vendor, module, standard, algorithms, sunset_date, page_sha256, fetched_at
			FROM pqr.cmvp_certificate WHERE cert = $1`, n).Scan(&c.Number, &c.Status, &c.Vendor, &c.Module, &c.Standard, &algs, &sunset, &c.SHA256, &fetched)
	})
	if err == nil && !fresh && s.now().Sub(fetched) < CacheFor {
		c.Algorithms = algs
		if sunset.Valid {
			c.Sunset = &sunset.Time
		}
		return &c, nil, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, nil, err
	}
	if s.CMVP == nil {
		return nil, nil, errors.New("e3: no CMVP client")
	}
	got, err := s.CMVP.Fetch(ctx, n)
	if err != nil {
		return nil, nil, err
	}
	diff := s.CMVP.CrossCheck(ctx, got)
	for _, d := range diff {
		s.log().Warn("CMVP mirror disagrees with NIST", "cert", n, "detail", d)
	}
	var sd any
	if got.Sunset != nil {
		sd = *got.Sunset
	}
	err = tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO pqr.cmvp_certificate (cert, status, vendor, module, standard, algorithms, sunset_date, page_sha256, source, fetched_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'nist', $9)
			ON CONFLICT (cert) DO UPDATE SET status = EXCLUDED.status, vendor = EXCLUDED.vendor, module = EXCLUDED.module,
			  standard = EXCLUDED.standard, algorithms = EXCLUDED.algorithms, sunset_date = EXCLUDED.sunset_date,
			  page_sha256 = EXCLUDED.page_sha256, source = EXCLUDED.source, fetched_at = EXCLUDED.fetched_at`,
			got.Number, got.Status, got.Vendor, got.Module, got.Standard, pq.StringArray(got.Algorithms), sd, got.SHA256, s.now())
		return err
	})
	return got, diff, err
}

func (s *Service) runCMVP(ctx context.Context, a answer) (*run, error) {
	sum := sha256.Sum256([]byte(a.body))
	r := &run{verifier: cmvp.Verifier, inputSHA: hex.EncodeToString(sum[:])}
	cl, err := cmvp.ParseClaim(a.body)
	if err != nil {
		r.summary, r.findings = err.Error(), []cmvp.Finding{{Kind: "problem", Detail: err.Error()}}
		return r, nil
	}
	r.cert = cl.Number
	c, diff, err := s.certificate(ctx, cl.Number, false)
	if err != nil {
		// A certificate NIST does not have is the supplier's problem; a
		// network failure is ours, and the job retries.
		if strings.Contains(err.Error(), "HTTP 404") || strings.Contains(err.Error(), "not certificate") {
			r.cert = 0
			r.summary = fmt.Sprintf("certificate #%d was not found on NIST's list", cl.Number)
			r.findings = []cmvp.Finding{{Kind: "problem", Detail: r.summary}}
			return r, nil
		}
		return nil, err
	}
	res := cmvp.Check(cl, c)
	for _, d := range diff {
		res.Findings = append(res.Findings, cmvp.Finding{Kind: "info", Detail: "cross-check: " + d})
	}
	r.passed, r.findings, r.rubric = res.E3, res.Findings, 1
	for _, f := range res.Findings {
		if f.Kind == "contradiction" {
			r.contradictions = append(r.contradictions, fmt.Sprintf("CMVP #%d: %s", cl.Number, f.Detail))
		}
	}
	r.summary = fmt.Sprintf("CMVP certificate #%d (%s, %s): %s", cl.Number, c.Module, c.Status,
		map[bool]string{true: "active, and the claim matches", false: "the claim is not confirmed"}[res.E3])
	return r, nil
}

// Recheck fetches every certificate a current grade rests on, and re-scores
// the suppliers whose certificate changed status (a certificate moved to
// historical stops counting: freshness 0).
func (s *Service) Recheck(ctx context.Context) (int, error) {
	var certs []int
	err := tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT DISTINCT v.cmvp_cert FROM pqr.verification v WHERE v.cmvp_cert IS NOT NULL ORDER BY 1`)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var n int
			if err := rs.Scan(&n); err != nil {
				return err
			}
			certs = append(certs, n)
		}
		return rs.Err()
	})
	if err != nil {
		return 0, err
	}
	changed := 0
	for _, n := range certs {
		var before string
		_ = tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, `SELECT status FROM pqr.cmvp_certificate WHERE cert = $1`, n).Scan(&before)
		})
		c, _, err := s.certificate(ctx, n, true)
		if err != nil {
			s.log().Warn("CMVP re-check failed", "cert", n, "err", err)
			continue
		}
		if strings.EqualFold(before, c.Status) {
			continue
		}
		changed++
		s.log().Info("CMVP certificate changed status", "cert", n, "from", before, "to", c.Status)
		err = tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			rs, err := tx.QueryContext(ctx, `SELECT DISTINCT supplier_id::text FROM pqr.verification WHERE cmvp_cert = $1`, n)
			if err != nil {
				return err
			}
			var sups []string
			for rs.Next() {
				var sp string
				if err := rs.Scan(&sp); err != nil {
					rs.Close()
					return err
				}
				sups = append(sups, sp)
			}
			rs.Close()
			for _, sp := range sups {
				if s.Rescore != nil {
					if err := s.Rescore(ctx, tx, sp); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err != nil {
			return changed, err
		}
	}
	return changed, nil
}

// truncate shortens s to at most n bytes without splitting a character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
