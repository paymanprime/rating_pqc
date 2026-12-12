package app

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/dispute"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Disputes (Stage 4 plan, "Disputes"): a supplier opens one about a finding;
// the signer acknowledges, the scheduler re-measures an observation and
// hands the supplier the recorded handshake, the signer decides, and an
// upheld dispute is corrected (a re-score and a notice to every buyer that
// saw the finding) before it closes. Buyers with the supplier on their list
// see its disputes and corrections.

func (s *Server) disputeRoutes() []Route {
	return []Route{
		{"GET", "/portal/disputes", SupplierWho, "", s.portalDisputes},
		{"POST", "/portal/disputes", SupplierWho, "", s.portalDisputeOpen},
		{"GET", "/portal/disputes/{id}", SupplierWho, "", s.portalDispute},
		{"GET", "/portal/disputes/{id}/records/{n}", SupplierWho, "", s.portalDisputeRecord},
		{"GET", "/portal/file", SupplierWho, "", s.portalFile},
		{"GET", "/staff/disputes", StaffWho, "", s.staffDisputes},
		{"GET", "/staff/disputes/{id}", StaffWho, "", s.staffDispute},
		{"POST", "/staff/disputes/{id}", StaffWho, "", s.staffDisputeAct},
	}
}

type disputeRow struct {
	ID, Subject, Finding, Endpoint, Reason, State, Outcome, Decision string
	Opened, ClockStart, AckDue, DecideDue                            time.Time
	RemeasureDue                                                     sql.NullTime
	Late                                                             []string
	Remeasure                                                        *dispute.Remeasurement
	Log                                                              []disputeLog
	Correction                                                       string
}

type disputeLog struct {
	At                 time.Time
	Actor, State, Note string
}

// disputeCols reads a dispute; the caller's policies decide which rows.
const disputeCols = `d.id::text, d.subject, d.finding, coalesce(d.endpoint, ''), d.reason, d.state, coalesce(d.outcome, ''),
	coalesce(d.decision, ''), d.opened_at, d.clock_start, d.ack_due, d.decide_due, d.remeasure_due, d.acked_at, d.remeasured_at,
	d.decided_at, d.remeasure_result, coalesce((SELECT c.description FROM pqr.correction c WHERE c.dispute_id = d.id), '')`

type scanner interface{ Scan(...any) error }

func scanDispute(r scanner, now time.Time) (disputeRow, error) {
	var d disputeRow
	var acked, remeasured, decided sql.NullTime
	var rm []byte
	err := r.Scan(&d.ID, &d.Subject, &d.Finding, &d.Endpoint, &d.Reason, &d.State, &d.Outcome, &d.Decision, &d.Opened, &d.ClockStart,
		&d.AckDue, &d.DecideDue, &d.RemeasureDue, &acked, &remeasured, &decided, &rm, &d.Correction)
	if err != nil {
		return d, err
	}
	if len(rm) > 0 {
		var x dispute.Remeasurement
		if json.Unmarshal(rm, &x) == nil {
			d.Remeasure = &x
		}
	}
	w := dispute.Dispute{ID: d.ID, Observation: d.Subject == "observation", State: dispute.State(d.State), Opened: d.ClockStart,
		Acked: acked.Time, Remeasured: remeasured.Time, Decided: decided.Time}
	if d.State != "closed" && d.State != "corrected" {
		d.Late = w.Late(now)
	}
	return d, nil
}

func queryDisputes(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, now time.Time, where string, args ...any) ([]disputeRow, error) {
	rs, err := q.Query(`SELECT `+disputeCols+` FROM pqr.dispute d WHERE `+where+` ORDER BY d.state = 'closed', d.opened_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []disputeRow
	for rs.Next() {
		d, err := scanDispute(rs, now)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rs.Err()
}

func disputeLogs(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, id string) ([]disputeLog, error) {
	rs, err := q.Query(`SELECT at, actor, state, note FROM pqr.dispute_log WHERE dispute_id = $1 ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []disputeLog
	for rs.Next() {
		var l disputeLog
		if err := rs.Scan(&l.At, &l.Actor, &l.State, &l.Note); err != nil {
			return nil, err
		}
		if strings.HasPrefix(l.Actor, "signer:") {
			l.Actor = "our signer" // the supplier and buyers see the role, not the person's address
		}
		out = append(out, l)
	}
	return out, rs.Err()
}

type portalDisputesPage struct {
	Disputes  []disputeRow
	Subjects  map[string]string
	Endpoints []string
	Artefacts []artefactRow
}

func (s *Server) portalDisputes(c *Call) error {
	p := portalDisputesPage{Subjects: dispute.Subjects}
	err := c.Tx(func(tx *sql.Tx) error {
		var err error
		if p.Disputes, err = queryDisputes(tx, s.now(), `d.supplier_id = $1`, c.P.Supplier); err != nil {
			return err
		}
		eps, err := loadEndpoints(tx, "", c.P.Supplier)
		if err != nil {
			return err
		}
		for _, e := range eps {
			if !e.Declared {
				p.Endpoints = append(p.Endpoints, fmt.Sprintf("%s:%d/%s", e.Host, e.Port, e.Protocol))
			}
		}
		p.Artefacts, err = supplierArtefacts(tx, c.P.Supplier)
		return err
	})
	if err != nil {
		return err
	}
	return c.render("portal_disputes", "Disputes", p)
}

func (s *Server) portalDisputeOpen(c *Call) error {
	f := c.R.PostFormValue
	in := dispute.Input{Subject: f("subject"), Finding: f("finding"), Endpoint: f("endpoint"), Reason: f("reason"), Artefact: f("artefact")}
	if in.Artefact != "" && !uuidLike(in.Artefact) {
		return Bad("Choose one of your uploads.")
	}
	var id string
	err := c.Tx(func(tx *sql.Tx) error {
		var err error
		if id, err = dispute.Raise(c.R.Context(), tx, c.P.Supplier, c.P.User, in, s.now()); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "dispute.open", "dispute:"+id, in.Subject+": "+in.Finding)
	})
	var ue *dispute.UserError
	if errors.As(err, &ue) {
		return Bad("%s", ue.Msg)
	}
	if err != nil {
		return err
	}
	if err := dispute.Updated(c.R.Context(), s.DB, id, "open"); err != nil {
		return err
	}
	return c.redirect("/portal/disputes/"+id, "Dispute opened. We acknowledge it within two business days.")
}

func (s *Server) loadSupplierDispute(c *Call, id string) (*disputeRow, error) {
	if !uuidLike(id) {
		return nil, ErrNotFound
	}
	var d disputeRow
	err := c.Tx(func(tx *sql.Tx) error {
		var err error
		d, err = scanDispute(tx.QueryRow(`SELECT `+disputeCols+` FROM pqr.dispute d WHERE d.id = $1 AND d.supplier_id = $2`, id, c.P.Supplier), s.now())
		if err != nil {
			return err
		}
		d.Log, err = disputeLogs(tx, id)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &d, err
}

func (s *Server) portalDispute(c *Call) error {
	d, err := s.loadSupplierDispute(c, c.R.PathValue("id"))
	if err != nil {
		return err
	}
	return c.render("portal_dispute", "Dispute", d)
}

// portalDisputeRecord hands the supplier a handshake record from its
// dispute's re-measurement: its own server's signature over what we saw.
func (s *Server) portalDisputeRecord(c *Call) error {
	d, err := s.loadSupplierDispute(c, c.R.PathValue("id"))
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(c.R.PathValue("n"))
	if err != nil || d.Remeasure == nil || n < 0 || n >= len(d.Remeasure.Measurements) || d.Remeasure.Measurements[n].Body == "" {
		return ErrNotFound
	}
	m := d.Remeasure.Measurements[n]
	b, err := base64.StdEncoding.DecodeString(m.Body)
	if err != nil {
		return err
	}
	c.W.Header().Set("Content-Type", "application/json")
	c.W.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="handshake-%s-%s.json"`, m.Region, m.Record[:16]))
	c.W.Header().Set("X-Content-Type-Options", "nosniff")
	_, err = c.W.Write(b)
	return err
}

// ---------------------------------------------------------------- the signer

func (s *Server) staffDisputes(c *Call) error {
	rows, err := queryDisputes(s.Grader, s.now(), `true`)
	if err != nil {
		return err
	}
	return c.staffRender("staff_disputes", "Disputes", rows)
}

func (s *Server) staffDispute(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return ErrNotFound
	}
	d, err := scanDispute(s.Grader.QueryRow(`SELECT `+disputeCols+` FROM pqr.dispute d WHERE d.id = $1`, id), s.now())
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if d.Log, err = disputeLogs(s.Grader, id); err != nil {
		return err
	}
	return c.staffRender("staff_dispute", "Dispute "+id[:8], d)
}

// staffDisputeAct moves a dispute one step. Acknowledging an observation
// starts its re-measurement; a correction re-scores the supplier and sends
// the notices.
func (s *Server) staffDisputeAct(c *Call) error {
	if err := s.staffPost(c); err != nil {
		return err
	}
	id := c.R.PathValue("id")
	if !uuidLike(id) {
		return ErrNotFound
	}
	f := c.R.PostFormValue
	action := f("action")
	tx, err := s.Grader.BeginTx(c.R.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	sup, err := dispute.Act(c.R.Context(), tx, id, c.staff.Email, action, f("outcome"), f("text"), s.now())
	var ue *dispute.UserError
	if errors.As(err, &ue) {
		return Bad("%s", ue.Msg)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(c.R.Context(), `INSERT INTO audit.log (tenant_id, supplier_id, actor, action, object, detail)
		VALUES ('00000000-0000-0000-0000-000000000000', $1, $2, $3, $4, $5)`, sup, "signer:"+c.staff.Email, "dispute."+action, "dispute:"+id,
		truncateText(strings.TrimSpace(f("outcome")+" "+f("text")), 500)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if err := dispute.Updated(c.R.Context(), s.DB, id, action); err != nil {
		return err
	}
	switch action {
	case "acknowledge":
		if err := dispute.Enqueue(c.R.Context(), s.DB, dispute.KindRemeasure, id); err != nil {
			return err
		}
	case "correct":
		if err := dispute.Enqueue(c.R.Context(), s.DB, dispute.KindNotice, id); err != nil {
			return err
		}
	}
	return c.redirect("/staff/disputes/"+id, "Done: "+action+".")
}

// ---------------------------------------------------------------- the supplier file

type fileItem struct {
	ID, Topic, Status, Source, Verifier string
	Grade                               sql.NullInt64
	Rubric                              sql.NullFloat64
	Graded                              sql.NullTime
}

type fileBuyer struct {
	Name     string
	Rating   *ratingRow
	Findings []findingLine
}

type findingLine struct{ Code, Ref, Detail string }

type supplierFilePage struct {
	Buyers        []fileBuyer
	Items         []fileItem
	Verifications []verificationRow
	Challenges    []challengeRow
	Evidence      []evidenceRow
	Disputes      []disputeRow
}

// portalFile is the supplier file (Stage 4 plan, "Supplier file"): every
// finding with its evidence and grade, open challenges and disputes, and the
// buyers that requested evidence. It shows the supplier what each buyer's
// rating says about it, and never one buyer's data to another buyer.
func (s *Server) portalFile(c *Call) error {
	var p supplierFilePage
	err := c.Tx(func(tx *sql.Tx) error {
		buyers, err := buyersOf(tx, c.P.Supplier)
		if err != nil {
			return err
		}
		// A finding is shown only if it names a question or an endpoint the
		// supplier's discovery found: never a buyer's declared endpoint or
		// data flow, which are that buyer's alone.
		public := map[string]bool{}
		for _, q := range s.Bank.Items {
			public[q.ID] = true
		}
		eps, err := loadEndpoints(tx, "", c.P.Supplier)
		if err != nil {
			return err
		}
		for _, e := range eps {
			if !e.Declared {
				public[fmt.Sprintf("%s:%d/%s", e.Host, e.Port, e.Protocol)] = true
			}
		}
		rs, err := tx.Query(`SELECT DISTINCT ON (tenant_id) tenant_id::text, computed_at, score::float8, lo::float8, hi::float8, coverage::float8,
			band, profile, method, findings FROM pqr.rating WHERE supplier_id = $1 ORDER BY tenant_id, computed_at DESC`, c.P.Supplier)
		if err != nil {
			return err
		}
		rated := map[string]fileBuyer{}
		for rs.Next() {
			var r ratingRow
			var t string
			var fs []byte
			if err := rs.Scan(&t, &r.At, &r.Score, &r.Lo, &r.Hi, &r.Coverage, &r.Band, &r.Profile, &r.Method, &fs); err != nil {
				rs.Close()
				return err
			}
			b := fileBuyer{Name: buyers[t], Rating: &r}
			for _, f := range decodeFindings(fs) {
				if public[f.Ref] {
					b.Findings = append(b.Findings, findingLine{f.Code, f.Ref, f.Detail})
				}
			}
			rated[t] = b
		}
		rs.Close()
		for t, n := range buyers {
			b, ok := rated[t]
			if !ok {
				b = fileBuyer{Name: n}
			}
			p.Buyers = append(p.Buyers, b)
		}
		sort.Slice(p.Buyers, func(i, j int) bool { return p.Buyers[i].Name < p.Buyers[j].Name })
		rs, err = tx.Query(`SELECT a.question_id, a.status, g.grade, g.rubric::float8, g.graded_at, coalesce(g.source, ''), coalesce(g.verifier, '')
			FROM pqr.answer a LEFT JOIN LATERAL (SELECT grade, rubric, graded_at, source, verifier FROM pqr.grade_queue q
			  WHERE q.answer_id = a.id AND q.state = 'graded' ORDER BY graded_at DESC LIMIT 1) g ON true
			WHERE a.supplier_id = $1 ORDER BY a.question_id`, c.P.Supplier)
		if err != nil {
			return err
		}
		for rs.Next() {
			var it fileItem
			if err := rs.Scan(&it.ID, &it.Status, &it.Grade, &it.Rubric, &it.Graded, &it.Source, &it.Verifier); err != nil {
				rs.Close()
				return err
			}
			if q, ok := s.Bank.Get(it.ID); ok {
				it.Topic = q.Topic
			}
			p.Items = append(p.Items, it)
		}
		rs.Close()
		if p.Verifications, err = loadVerifications(tx, c.P.Supplier); err != nil {
			return err
		}
		if p.Challenges, p.Evidence, err = s.loadEvidence(tx, c.P.Supplier, ""); err != nil {
			return err
		}
		p.Disputes, err = queryDisputes(tx, s.now(), `d.supplier_id = $1 AND d.state <> 'closed'`, c.P.Supplier)
		return err
	})
	if err != nil {
		return err
	}
	return c.render("portal_file", "Your file", p)
}
