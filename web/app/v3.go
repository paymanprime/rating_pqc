package app

import (
	"database/sql"
	"net/http"
	"strconv"
	"strings"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/grading"
)

// V3, blind double grading (Stage 4 plan, "V3: grading reliability"): a
// separate view in which each grader grades the drawn pairs without seeing
// the queue's grade, the agent's proposals or the other grader's grade
// (the database shows each grader only their own grades). A second grader
// from outside signs in like a signer but may use only this view.
func (s *Server) v3Routes() []Route {
	return []Route{
		{"GET", "/staff/v3", StaffWho, "", s.v3Runs},
		{"GET", "/staff/v3/pairs/{id}", StaffWho, "", s.v3Pair},
		{"POST", "/staff/v3/pairs/{id}", StaffWho, "", s.v3Grade},
		{"GET", "/staff/v3/pairs/{id}/pages/{n}", StaffWho, "", s.v3Page},
	}
}

// v3Only reports a grader who may use only the V3 view.
func (s *Server) v3Only(c *Call, rt Route) bool {
	return c.staff != nil && s.V3Graders[c.staff.Email] && !strings.HasPrefix(rt.Path, "/staff/v3") && rt.Path != "/staff/signout"
}

func (c *Call) actor() string { return "signer:" + c.staff.Email }

// graderTx runs f on the grader's connection as this grader.
func (s *Server) graderTx(c *Call, f func(*sql.Tx) error) error {
	tx, err := s.Grader.BeginTx(c.R.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT set_config('app.actor', $1, true)`, c.actor()); err != nil {
		return err
	}
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type v3Run struct {
	Run   string
	Pairs int
	Mine  int
	Next  string
}

func (s *Server) v3Runs(c *Call) error {
	var runs []v3Run
	err := s.graderTx(c, func(tx *sql.Tx) error {
		// Stage 5: in the double-grading run, a signer never grades an item
		// they graded first (the stratum names the first grader); outside
		// graders grade V3's runs only.
		rs, err := tx.Query(`SELECT p.run, count(*), count(g.pair_id),
			(SELECT x.id::text FROM pqr.v3_pair x WHERE x.run = p.run AND NOT EXISTS (SELECT 1 FROM pqr.v3_grade y WHERE y.pair_id = x.id)
			  AND NOT (x.run = $2 AND x.stratum = $1) ORDER BY x.position LIMIT 1)
			FROM pqr.v3_pair p LEFT JOIN pqr.v3_grade g ON g.pair_id = p.id WHERE NOT (p.run = $2 AND $3) GROUP BY p.run ORDER BY p.run`,
			c.staff.Email, grading.Run, s.V3Graders[c.staff.Email])
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var r v3Run
			var next sql.NullString
			if err := rs.Scan(&r.Run, &r.Pairs, &r.Mine, &next); err != nil {
				return err
			}
			r.Next = next.String
			runs = append(runs, r)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	return c.staffRender("staff_v3", "Blind grading", runs)
}

type v3View struct {
	ID, Run, Stratum, Body, NAReason, SignedBy, ArtefactID, Filename string
	Position, Of                                                     int
	Q                                                                evidence.Question
	NA                                                               bool
	Dated                                                            sql.NullTime
	Pages                                                            []int
	Done                                                             bool
	Rubric, Grade, Note                                              string
}

func (s *Server) loadV3(c *Call, id string) (*v3View, error) {
	v := &v3View{ID: id}
	var qid string
	var art sql.NullString
	var pages int
	err := s.graderTx(c, func(tx *sql.Tx) error {
		err := tx.QueryRow(`SELECT p.run, p.stratum, p.position, (SELECT count(*) FROM pqr.v3_pair x WHERE x.run = p.run), q.question_id,
			a.body, a.not_applicable, a.na_reason, a.dated_at, a.signed_by, q.artefact_id::text, coalesce(f.filename, ''), coalesce(f.pages, 0)
			FROM pqr.v3_pair p JOIN pqr.grade_queue q ON q.id = p.queue_id JOIN pqr.answer a ON a.id = q.answer_id
			LEFT JOIN pqr.artefact f ON f.id = q.artefact_id AND f.state = 'converted' WHERE p.id = $1`, id).
			Scan(&v.Run, &v.Stratum, &v.Position, &v.Of, &qid, &v.Body, &v.NA, &v.NAReason, &v.Dated, &v.SignedBy, &art, &v.Filename, &pages)
		if err != nil {
			return err
		}
		var rubric sql.NullFloat64
		var grade sql.NullInt64
		err = tx.QueryRow(`SELECT rubric::float8, grade, note FROM pqr.v3_grade WHERE pair_id = $1`, id).Scan(&rubric, &grade, &v.Note)
		if err == nil {
			v.Done, v.Rubric, v.Grade = true, strconv.FormatFloat(rubric.Float64, 'g', -1, 64), strconv.FormatInt(grade.Int64, 10)
			return nil
		}
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	q, ok := s.Bank.Get(qid)
	if !ok {
		return nil, ErrNotFound
	}
	v.Q, v.ArtefactID = *q, art.String
	for i := 1; i <= pages; i++ {
		v.Pages = append(v.Pages, i)
	}
	return v, nil
}

func (s *Server) v3Pair(c *Call) error {
	v, err := s.loadV3(c, c.R.PathValue("id"))
	if err != nil {
		return err
	}
	return c.staffRender("staff_v3_pair", "Blind grading: pair "+strconv.Itoa(v.Position), v)
}

func (s *Server) v3Grade(c *Call) error {
	if err := s.staffPost(c); err != nil {
		return err
	}
	id := c.R.PathValue("id")
	rubric, err := strconv.ParseFloat(c.R.PostFormValue("rubric"), 64)
	if err != nil || (rubric != 0 && rubric != 0.5 && rubric != 1) {
		return Bad("Choose the rubric level: 0, 0.5 or 1.")
	}
	grade, err := strconv.Atoi(c.R.PostFormValue("grade"))
	if err != nil || grade < 0 || grade > 2 {
		return Bad("Choose the grade: E0, E1 or E2.")
	}
	note := truncateText(strings.TrimSpace(c.R.PostFormValue("note")), 1000)
	var next sql.NullString
	err = s.graderTx(c, func(tx *sql.Tx) error {
		var run, stratum string
		if err := tx.QueryRow(`SELECT run, stratum FROM pqr.v3_pair WHERE id = $1`, id).Scan(&run, &stratum); err != nil {
			return err
		}
		if run == grading.Run && (stratum == c.staff.Email || s.V3Graders[c.staff.Email]) {
			return Bad("This item is graded again by a signer who did not grade it first.")
		}
		if _, err := tx.Exec(`INSERT INTO pqr.v3_grade (pair_id, grader, rubric, grade, note) VALUES ($1, $2, $3, $4, $5)`,
			id, c.actor(), rubric, grade, note); err != nil {
			if strings.Contains(err.Error(), "duplicate key") {
				return Bad("You have graded this pair already; grades in V3 are final.")
			}
			return err
		}
		err := tx.QueryRow(`SELECT x.id::text FROM pqr.v3_pair x WHERE x.run = $1 AND NOT EXISTS (SELECT 1 FROM pqr.v3_grade y WHERE y.pair_id = x.id)
			AND NOT (x.run = $2 AND x.stratum = $3) ORDER BY x.position LIMIT 1`, run, grading.Run, c.staff.Email).Scan(&next)
		if err == sql.ErrNoRows {
			return nil // the run is done
		}
		return err
	})
	if err != nil {
		return err
	}
	if next.Valid {
		return c.redirect("/staff/v3/pairs/"+next.String, "Graded.")
	}
	return c.redirect("/staff/v3", "Graded. That was the last pair of the run.")
}

func (s *Server) v3Page(c *Call) error {
	v, err := s.loadV3(c, c.R.PathValue("id"))
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(c.R.PathValue("n"))
	if err != nil || n < 1 || n > len(v.Pages) || v.ArtefactID == "" || s.Pages == nil {
		return ErrNotFound
	}
	return servePage(c, s.Pages, v.ArtefactID, n)
}

// v3Refuse stops a V3-only grader outside the V3 view.
func (s *Server) v3Refuse(w http.ResponseWriter, r *http.Request, c *Call) {
	if r.Method == http.MethodGet {
		http.Redirect(w, r, "/staff/v3", http.StatusSeeOther)
		return
	}
	s.page(w, http.StatusForbidden, "error", c.view("Not allowed", "Your account may use the blind-grading view only."))
}
