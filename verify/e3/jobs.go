package e3

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/store"
)

// Job kinds.
const (
	KindVerify  = "e3_verify"    // one answer's evidence
	KindRecheck = "cmvp_recheck" // weekly: certificates in use
)

// VerifyArgs names the answer to verify.
type VerifyArgs struct {
	Answer string `json:"answer"`
}

// Jobs is the worker's side.
type Jobs struct {
	S *Service
	// On reports the global "verifiers" flag; off, jobs wait.
	On func(ctx context.Context) (bool, error)
}

// Register adds the job kinds.
func (j *Jobs) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindVerify] = jobq.Kind{Handler: j.verify, Timeout: 2 * time.Minute, MaxAttempts: 8}
	q.Kinds[KindRecheck] = jobq.Kind{Handler: j.recheck, Timeout: 30 * time.Minute}
}

// Enqueue asks for an answer to be verified. key distinguishes submissions
// (the answer's submission time, or the artefact): a repeat is ignored.
func Enqueue(ctx context.Context, q store.Querier, answer, key string) error {
	_, err := jobq.Insert(ctx, q, KindVerify, answer+":"+key, VerifyArgs{Answer: answer}, time.Time{})
	return err
}

// Schedule queues this week's re-check, Mondays at 06:20 UTC.
func (j *Jobs) Schedule(ctx context.Context) error {
	now := j.S.now().UTC()
	day := now.Truncate(24 * time.Hour)
	monday := day.AddDate(0, 0, -((int(day.Weekday()) + 6) % 7))
	_, err := jobq.Insert(ctx, j.S.DB, KindRecheck, monday.Format("2006-01-02"), struct{}{}, monday.Add(6*time.Hour+20*time.Minute))
	return err
}

func (j *Jobs) on(ctx context.Context) (bool, error) {
	if j.On == nil {
		return true, nil
	}
	return j.On(ctx)
}

func (j *Jobs) verify(ctx context.Context, _ *sql.Tx, job jobq.Job) error {
	var a VerifyArgs
	if err := json.Unmarshal(job.Args, &a); err != nil || a.Answer == "" {
		return jobq.Permanent(errors.New("e3: bad arguments"))
	}
	if on, err := j.on(ctx); err != nil {
		return err
	} else if !on {
		return jobq.Snooze(time.Hour) // turned on at R2a; nothing is lost meanwhile
	}
	out, err := j.S.Verify(ctx, a.Answer)
	if errors.Is(err, ErrWaiting) {
		return jobq.Snooze(24 * time.Hour)
	}
	if err != nil {
		return err
	}
	j.S.log().Info("verified", "answer", a.Answer, "kind", out.Kind, "passed", out.Passed, "verification", out.Verification,
		"confirm", out.Confirm, "sample", out.Sample, "skipped", out.Skipped)
	return nil
}

func (j *Jobs) recheck(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
	if on, err := j.on(ctx); err != nil || !on {
		return err
	}
	n, err := j.S.Recheck(ctx)
	j.S.log().Info("CMVP re-check", "changed", n)
	return err
}
