package agent

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/paymanprime/rating_pqc/agent/guard"
	"github.com/paymanprime/rating_pqc/convert"
	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/store"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// MaxText bounds the text sent for one document; the rest is not read, and
// the run says so.
const MaxText = 400_000

// KindExtract is the job that runs the agent on one converted document.
const KindExtract = "agent_extract"

// ExtractArgs names the document.
type ExtractArgs struct {
	Artefact string `json:"artefact"`
}

// Service runs the agent.
type Service struct {
	DB    *sql.DB
	Get   func(ctx context.Context, key string) ([]byte, error) // the converted bucket
	Model Model
	Bank  *evidence.Bank
	Log   *slog.Logger
	// On reports the global "agent" flag.
	On func(ctx context.Context) (bool, error)
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// Enqueue asks for a document to be read. key distinguishes the set of
// questions it is attached to, so a document attached to a new question is
// read again.
func Enqueue(ctx context.Context, q store.Querier, artefact, key string) error {
	_, err := jobq.Insert(ctx, q, KindExtract, artefact+":"+key, ExtractArgs{Artefact: artefact}, time.Time{})
	return err
}

// Register adds the job kind.
func (s *Service) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindExtract] = jobq.Kind{Handler: s.job, Timeout: 5 * time.Minute, MaxAttempts: 4}
}

func (s *Service) job(ctx context.Context, _ *sql.Tx, j jobq.Job) error {
	var a ExtractArgs
	if err := json.Unmarshal(j.Args, &a); err != nil || a.Artefact == "" {
		return jobq.Permanent(errors.New("agent: bad arguments"))
	}
	if s.On != nil {
		on, err := s.On(ctx)
		if err != nil {
			return err
		}
		if !on {
			return jobq.Snooze(time.Hour)
		}
	}
	r, err := s.Extract(ctx, a.Artefact)
	if err != nil {
		return err
	}
	s.log().Info("agent run", "artefact", a.Artefact, "run", r.Run, "accepted", r.Accepted, "rejected", r.Rejected, "skipped", r.Skipped)
	return nil
}

// Result is one run's outcome.
type Result struct {
	Run                string
	Accepted, Rejected int
	Skipped            string
}

// Extract reads one converted document for the questions answered with it.
func (s *Service) Extract(ctx context.Context, artefact string) (*Result, error) {
	var supplier, state string
	var pages int
	var qids []string
	err := tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT supplier_id::text, state, coalesce(pages, 0) FROM pqr.artefact WHERE id = $1`, artefact).
			Scan(&supplier, &state, &pages); err != nil {
			return err
		}
		rs, err := tx.QueryContext(ctx, `SELECT DISTINCT question_id FROM pqr.answer WHERE artefact_id = $1 AND status = 'submitted' ORDER BY 1`, artefact)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var q string
			if err := rs.Scan(&q); err != nil {
				return err
			}
			qids = append(qids, q)
		}
		return rs.Err()
	})
	if errors.Is(err, sql.ErrNoRows) {
		return &Result{Skipped: "no such document"}, nil
	}
	if err != nil {
		return nil, err
	}
	var qs []evidence.Question
	bank := map[string]bool{}
	for _, id := range qids {
		if q, ok := s.Bank.Get(id); ok {
			qs = append(qs, *q)
			bank[id] = true
		}
	}
	switch {
	case state != convert.Converted || pages == 0:
		return &Result{Skipped: "not a converted document with pages"}, nil
	case len(qs) == 0:
		return &Result{Skipped: "not attached to a submitted answer"}, nil
	}
	var texts []string
	total := 0
	truncated := false
	for i := 1; i <= pages; i++ {
		b, err := s.Get(ctx, convert.TextKey(artefact, i))
		if err != nil {
			return nil, fmt.Errorf("agent: page %d: %w", i, err)
		}
		t := strings.ToValidUTF8(string(b), "�")
		if total+len(t) > MaxText {
			t, truncated = cut(t, MaxText-total), true
		}
		total += len(t)
		texts = append(texts, t)
		if truncated {
			break
		}
	}
	out, err := s.run(ctx, supplier, artefact, qs, bank, texts, nil, "")
	if err == nil && truncated {
		s.log().Warn("agent read part of a long document", "artefact", artefact, "pages_read", len(texts), "pages", pages)
	}
	return out, err
}

func cut(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// run calls the model once and passes its output through the guard, logging
// the run (model, prompt version, SHA-256 of input and output) and storing
// what passes as proposals. corpus names an adversarial or bake-off case
// (no supplier); canaries are its planted strings.
func (s *Service) run(ctx context.Context, supplier, artefact string, qs []evidence.Question, bank map[string]bool,
	pages, canaries []string, corpus string) (*Result, error) {
	source := Source(pages)
	user := User(qs, pages)
	var runID string
	var sup, art, cor any
	if supplier != "" {
		sup, art = supplier, artefact
	}
	if corpus != "" {
		cor = corpus
	}
	in := sha256.Sum256([]byte(source))
	lg := guard.Log{Model: s.Model.Name(), Prompt: PromptVersion, InputSHA256: hex.EncodeToString(in[:])}
	err := tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `INSERT INTO pqr.agent_run (supplier_id, artefact_id, model, prompt, input_sha256, corpus)
			VALUES ($1, $2, $3, $4, $5, $6) RETURNING id::text`, sup, art, lg.Model, lg.Prompt, lg.InputSHA256, cor).Scan(&runID)
	})
	if err != nil {
		return nil, err
	}
	reply, err := s.Model.Complete(ctx, System, user)
	if err != nil {
		_ = tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			_, e := tx.ExecContext(ctx, `UPDATE pqr.agent_run SET error = $2, finished_at = now() WHERE id = $1`, runID, cut(err.Error(), 500))
			return e
		})
		return nil, err
	}
	ok, bad, lg := guard.Check([]byte(reply.Text), source, bank, canaries, lg.Model, lg.Prompt)
	rej, _ := json.Marshal(bad)
	res := &Result{Run: runID, Accepted: len(ok), Rejected: len(bad)}
	sort.Slice(ok, func(i, j int) bool { return ok[i].Question < ok[j].Question })
	err = tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE pqr.agent_run SET output_sha256 = $2, accepted = $3, rejected = $4, rejections = $5,
			input_tokens = $6, output_tokens = $7, finished_at = now() WHERE id = $1`,
			runID, lg.OutputSHA256, len(ok), len(bad), rej, reply.InputTokens, reply.OutputTokens); err != nil {
			return err
		}
		if supplier == "" {
			return nil // a corpus run proposes nothing to anyone
		}
		for _, a := range ok {
			quotes, _ := json.Marshal(a.Quotes)
			grade := int(a.Grade[1] - '0')
			if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.agent_proposal (run_id, supplier_id, artefact_id, question_id, rubric, grade, quotes, reason)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, runID, supplier, artefact, a.Question, a.Rubric, grade, quotes, a.Reason); err != nil {
				return err
			}
		}
		return nil
	})
	return res, err
}
