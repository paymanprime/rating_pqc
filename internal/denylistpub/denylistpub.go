// Package denylistpub is the scheduled task that turns opt-out requests into a
// new signed deny list, and the commands a person uses to review it. It runs in
// the application account every five minutes.
package denylistpub

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/probe/denylist"
	"github.com/paymanprime/rating_pqc/probe/optout"
)

// Message is one intake message.
type Message struct {
	ID, Receipt, Body string
	SentAt            time.Time
}

// Queue is the opt-out intake queue.
type Queue interface {
	Receive(ctx context.Context, max int) ([]Message, error)
	Delete(ctx context.Context, receipt string) error
}

// Store is the deny-list bucket. Get returns an error wrapping
// awsapi.ErrNotFound for a missing key; PutIfAbsent one wrapping
// awsapi.ErrExists when the key is taken.
type Store interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Put(ctx context.Context, key, contentType string, b []byte) error
	PutIfAbsent(ctx context.Context, key, contentType string, b []byte) error
	Delete(ctx context.Context, key string) error
}

// Signer signs with the deny-list key and returns its public half.
type Signer interface {
	denylist.Signer
	PublicKey(ctx context.Context) (*ecdsa.PublicKey, error)
}

// Metrics publishes data points (CloudWatch in production).
type Metrics interface {
	PutMetrics(ctx context.Context, namespace string, ms []awsapi.Metric) error
}

// Object keys in the deny-list bucket.
const (
	CurrentKey = "denylist/signed.json" // what probe hosts fetch
	archiveFmt = "denylist/archive/%020d.json"
	heldPrefix = "denylist/held/"
	Namespace  = "PQR/Conduct"
)

// Publisher holds the publishing task's dependencies.
type Publisher struct {
	Q       Queue
	S       Store
	Signer  Signer
	KeyID   string
	Metrics Metrics
	Log     *slog.Logger
	Now     func() time.Time
	// MaxMessages bounds one run; the rest wait five minutes.
	MaxMessages int
}

func (p *Publisher) now() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *Publisher) log() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.Default()
}

// Current reads and verifies the published list. It returns nil, nil before the
// first publication.
func (p *Publisher) Current(ctx context.Context) (*denylist.List, error) {
	b, err := p.S.Get(ctx, CurrentKey)
	if errors.Is(err, awsapi.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s denylist.Signed
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("current deny list: %w", err)
	}
	pub, err := p.Signer.PublicKey(ctx)
	if err != nil {
		return nil, err
	}
	l, err := denylist.Verify(s.List, s.Signature, pub)
	if err != nil {
		// Never build on a list we cannot verify: a person must look.
		return nil, fmt.Errorf("current deny list does not verify; refusing to publish over it: %w", err)
	}
	return l, nil
}

// ErrLostRace means another publisher wrote the same serial first. Nothing was
// deleted from the queue, so the next run picks the requests up again.
var ErrLostRace = errors.New("deny list: another publisher wrote this serial first")

// commit signs next, claims its serial in the archive, then replaces the
// current list. The archive write is conditional, so two publishers racing for
// one serial cannot both succeed.
func (p *Publisher) commit(ctx context.Context, next *denylist.List) (*denylist.Signed, error) {
	s, err := denylist.Sign(ctx, next, p.Signer, p.KeyID)
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(s)
	if err := p.S.PutIfAbsent(ctx, fmt.Sprintf(archiveFmt, next.Serial), "application/json", b); err != nil {
		if errors.Is(err, awsapi.ErrExists) {
			return nil, fmt.Errorf("%w (serial %d)", ErrLostRace, next.Serial)
		}
		return nil, err
	}
	if err := p.S.Put(ctx, CurrentKey, "application/json", b); err != nil {
		return nil, err
	}
	return s, nil
}

// RunResult summarises one publishing run.
type RunResult struct {
	Serial   uint64           `json:"serial"`
	Messages int              `json:"messages"`
	Outcome  denylist.Outcome `json:"outcome"`
	At       time.Time        `json:"at"`
}

// Publish reads the intake queue, applies every valid request at once, signs and
// publishes the new list, records the run, and only then deletes the messages.
// It runs even with an empty queue, so the list's issue time stays fresh.
func (p *Publisher) Publish(ctx context.Context) (*RunResult, error) {
	now := p.now()
	cur, err := p.Current(ctx)
	if err != nil {
		return nil, err
	}
	max := p.MaxMessages
	if max == 0 {
		max = 500
	}
	var msgs []Message
	for len(msgs) < max {
		batch, err := p.Q.Receive(ctx, min(10, max-len(msgs)))
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			break
		}
		msgs = append(msgs, batch...)
	}
	var reqs []optout.Request
	malformed := map[string]string{}
	oldest := now
	for _, m := range msgs {
		var r optout.Request
		if err := json.Unmarshal([]byte(m.Body), &r); err != nil || r.Ref == "" {
			malformed["msg:"+m.ID] = "not an opt-out request"
			continue
		}
		reqs = append(reqs, r)
		if !m.SentAt.IsZero() && m.SentAt.Before(oldest) {
			oldest = m.SentAt
		}
	}
	next, out := denylist.Apply(cur, reqs, now)
	for k, v := range malformed {
		out.Rejected[k] = v
	}
	if _, err := p.commit(ctx, next); err != nil {
		return nil, err
	}
	for _, r := range reqs {
		if _, ok := out.Held[r.Ref]; ok {
			b, _ := json.Marshal(r)
			if err := p.S.Put(ctx, heldPrefix+r.Ref+".json", "application/json", b); err != nil {
				return nil, err // the list is out; the messages stay and are re-held next run
			}
		}
	}
	res := &RunResult{Serial: next.Serial, Messages: len(msgs), Outcome: out, At: now}
	rb, _ := json.Marshal(res)
	if err := p.S.Put(ctx, fmt.Sprintf("denylist/runs/%s-%020d.json", now.Format("20060102T150405Z"), next.Serial), "application/json", rb); err != nil {
		return nil, err
	}
	for _, m := range msgs {
		if err := p.Q.Delete(ctx, m.Receipt); err != nil {
			p.log().Error("delete intake message", "id", m.ID, "err", err) // reprocessing is harmless: entries are deduplicated
		}
	}
	if p.Metrics != nil {
		ms := []awsapi.Metric{
			{Name: "DenyListPublished", Value: 1, Unit: "Count"},
			{Name: "DenyListSerial", Value: float64(next.Serial), Unit: "None"},
			{Name: "OptOutsApplied", Value: float64(len(out.Applied)), Unit: "Count"},
			{Name: "OptOutsHeld", Value: float64(len(out.Held)), Unit: "Count"},
			{Name: "OptOutsRejected", Value: float64(len(out.Rejected)), Unit: "Count"},
			{Name: "OldestOptOutAgeSeconds", Value: now.Sub(oldest).Seconds(), Unit: "Seconds"},
		}
		if err := p.Metrics.PutMetrics(ctx, Namespace, ms); err != nil {
			p.log().Error("metrics", "err", err)
		}
	}
	p.log().Info("deny list published", "serial", next.Serial, "applied", len(out.Applied), "held", len(out.Held), "rejected", len(out.Rejected))
	return res, nil
}

// Remove drops an entry, with a reason and the name of the person.
func (p *Publisher) Remove(ctx context.Context, typ, value, reason, by string) (*denylist.Removal, error) {
	cur, err := p.Current(ctx)
	if err != nil || cur == nil {
		return nil, fmt.Errorf("no current list: %v", err)
	}
	next, rec, err := denylist.Remove(cur, typ, value, reason, by, p.now())
	if err != nil {
		return nil, err
	}
	if _, err := p.commit(ctx, next); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(rec)
	return &rec, p.S.Put(ctx, fmt.Sprintf("denylist/removals/%020d.json", next.Serial), "application/json", b)
}

// Decision is the record of a person's decision on a held request.
type Decision struct {
	Request  optout.Request `json:"request"`
	Approved bool           `json:"approved"`
	Reason   string         `json:"reason"`
	By       string         `json:"by"`
	At       time.Time      `json:"at"`
	Serial   uint64         `json:"serial,omitempty"`
}

// Decide approves (adds as verified) or declines a held request.
func (p *Publisher) Decide(ctx context.Context, ref string, approve bool, reason, by string) (*Decision, error) {
	if reason == "" || by == "" {
		return nil, errors.New("a decision needs a reason and the name of the person")
	}
	b, err := p.S.Get(ctx, heldPrefix+ref+".json")
	if err != nil {
		return nil, err
	}
	var r optout.Request
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	d := &Decision{Request: r, Approved: approve, Reason: reason, By: by, At: p.now()}
	if approve {
		cur, err := p.Current(ctx)
		if err != nil {
			return nil, err
		}
		next, err := denylist.Add(cur, r.ScopeType, r.Scope, r.Ref, true, d.At)
		if err != nil {
			return nil, err
		}
		if _, err := p.commit(ctx, next); err != nil {
			return nil, err
		}
		d.Serial = next.Serial
	}
	db, _ := json.Marshal(d)
	if err := p.S.Put(ctx, "denylist/decisions/"+ref+".json", "application/json", db); err != nil {
		return nil, err
	}
	return d, p.S.Delete(ctx, heldPrefix+ref+".json")
}

// ScopeLine formats an entry for people.
func ScopeLine(e denylist.Entry) string {
	v := "unverified"
	if e.Verified {
		v = "verified"
	}
	return strings.Join([]string{e.Type, e.Value, e.Added.Format(time.RFC3339), e.Ref, v}, "\t")
}
