package auditchain

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/paymanprime/rating_pqc/auditlog"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Job kinds.
const (
	KindCheckpoint = "audit_checkpoint" // hourly: sign every head that moved
	KindVerify     = "audit_verify"     // nightly: every chain whole, in the database
	KindDeliver    = "audit_deliver"    // daily: each destination's new records, to its bucket
)

// Bucket writes one object to a customer's bucket.
type Bucket interface {
	PutObject(ctx context.Context, bucket, key, contentType string, body []byte) error
}

// Jobs runs the chain's jobs.
type Jobs struct {
	DB     *sql.DB
	Signer Signer
	Bucket Bucket
	Metric func(ctx context.Context, name string, v float64)
	Now    func() time.Time
	Log    *slog.Logger
}

func (j *Jobs) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

func (j *Jobs) log() *slog.Logger {
	if j.Log != nil {
		return j.Log
	}
	return slog.Default()
}

func (j *Jobs) metric(ctx context.Context, name string, v float64) {
	if j.Metric != nil {
		j.Metric(ctx, name, v)
	}
}

// Register adds the jobs to the queue.
func (j *Jobs) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindCheckpoint] = jobq.Kind{Handler: j.checkpoint, Timeout: 10 * time.Minute}
	q.Kinds[KindVerify] = jobq.Kind{Handler: j.verify, Timeout: 30 * time.Minute}
	q.Kinds[KindDeliver] = jobq.Kind{Handler: j.deliver, Timeout: 30 * time.Minute}
}

// Schedule queues this hour's checkpoint, and the day's check and deliveries.
func (j *Jobs) Schedule(ctx context.Context) error {
	now := j.now().UTC()
	if j.Signer != nil {
		if _, err := jobq.Insert(ctx, j.DB, KindCheckpoint, now.Format("2006-01-02T15"), struct{}{}, now.Truncate(time.Hour).Add(5*time.Minute)); err != nil {
			return err
		}
	}
	day := now.Format("2006-01-02")
	if _, err := jobq.Insert(ctx, j.DB, KindVerify, day, struct{}{}, now.Truncate(24*time.Hour).Add(3*time.Hour)); err != nil {
		return err
	}
	if j.Bucket != nil {
		if _, err := jobq.Insert(ctx, j.DB, KindDeliver, day, struct{}{}, now.Truncate(24*time.Hour).Add(4*time.Hour)); err != nil {
			return err
		}
	}
	return nil
}

// Checkpoint signs every head that has moved since its last checkpoint, and
// the closed Stage 3 log's head once. It returns the heads signed.
func (j *Jobs) Checkpoint(ctx context.Context) (int, error) {
	if j.Signer == nil {
		return 0, errors.New("auditchain: no signer")
	}
	type head struct {
		tenant string
		seq    int64
		hash   []byte
	}
	var heads []head
	var legacy *head
	err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT tenant_id::text, seq, hash FROM audit.due()`)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var h head
			if err := rs.Scan(&h.tenant, &h.seq, &h.hash); err != nil {
				return err
			}
			heads = append(heads, h)
		}
		if err := rs.Err(); err != nil {
			return err
		}
		var l head
		err = tx.QueryRowContext(ctx, `SELECT seq, hash FROM audit.legacy_due()`).Scan(&l.seq, &l.hash)
		if err == nil {
			l.tenant = LegacyChain
			legacy = &l
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	// Signed outside the transaction: the signing service may take a
	// moment, and each head is stored only if the chain still has it.
	signed := 0
	for _, h := range heads {
		at := j.now().UTC().Truncate(time.Microsecond)
		c := auditlog.Checkpoint{Tenant: h.tenant, Seq: h.seq, Hash: hex.EncodeToString(h.hash), SignedAt: at}
		sigs, err := j.Signer.SignCheckpoint(ctx, auditlog.CheckpointMessage(c))
		if err != nil {
			return signed, fmt.Errorf("auditchain: signing tenant %s at %d: %w", h.tenant, h.seq, err)
		}
		if err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			for _, s := range sigs {
				if _, err := tx.ExecContext(ctx, `SELECT audit.checkpoint_add($1, $2, $3, $4, $5, $6, $7)`,
					h.tenant, h.seq, h.hash, at, s.Alg, s.KeyID, s.Sig); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return signed, err
		}
		signed++
	}
	if legacy != nil {
		at := j.now().UTC().Truncate(time.Microsecond)
		c := auditlog.Checkpoint{Tenant: LegacyChain, Seq: legacy.seq, Hash: hex.EncodeToString(padHash(legacy.hash)), SignedAt: at}
		if c.Seq < 1 {
			c.Seq = 1 // an empty Stage 3 log: its genesis, signed as record 1's place
		}
		sigs, err := j.Signer.SignCheckpoint(ctx, auditlog.CheckpointMessage(c))
		if err != nil {
			return signed, fmt.Errorf("auditchain: signing the Stage 3 log's head: %w", err)
		}
		if err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			for _, s := range sigs {
				if _, err := tx.ExecContext(ctx, `SELECT audit.legacy_sign($1, $2, $3, $4)`, s.Alg, s.KeyID, s.Sig, at); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return signed, err
		}
	}
	return signed, nil
}

// padHash gives the Stage 3 log's head as 32 bytes (an empty log's is the
// genesis already).
func padHash(h []byte) []byte {
	if len(h) == 32 {
		return h
	}
	out := make([]byte, 32)
	copy(out, h)
	return out
}

func (j *Jobs) checkpoint(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
	n, err := j.Checkpoint(ctx)
	j.metric(ctx, "AuditCheckpoints", float64(n))
	return err
}

// Broken lists chains the database's own check rejects.
func (j *Jobs) Broken(ctx context.Context) ([]string, error) {
	var out []string
	err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT tenant_id::text, records, coalesce(first_bad, -1) FROM audit.broken()`)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var t string
			var n, bad int64
			if err := rs.Scan(&t, &n, &bad); err != nil {
				return err
			}
			out = append(out, fmt.Sprintf("tenant %s: %d records, first bad %d", t, n, bad))
		}
		return rs.Err()
	})
	return out, err
}

func (j *Jobs) verify(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
	bad, err := j.Broken(ctx)
	if err != nil {
		return err
	}
	for _, b := range bad {
		j.log().Error("audit chain broken", "chain", b)
	}
	j.metric(ctx, "AuditChainsBroken", float64(len(bad)))
	return nil
}

// Destination is where a tenant's chain is delivered daily.
type Destination struct {
	Tenant, Bucket, Prefix string
	LastSeq                int64
}

// ObjectKey is where one delivery is written: under the prefix, the
// tenant and the date, named by the seq range, so a delivery written twice
// writes the same objects.
func ObjectKey(d Destination, day time.Time, from, to int64, kind string) string {
	return fmt.Sprintf("%s%s/%s/%012d-%012d.%s", d.Prefix, d.Tenant, day.UTC().Format("2006/01/02"), from, to, kind)
}

// Deliver writes one destination's records since its last delivery, with
// the checkpoints covering them, and records how far it got.
func (j *Jobs) Deliver(ctx context.Context, d Destination) (int, error) {
	if j.Bucket == nil {
		return 0, errors.New("auditchain: no bucket client")
	}
	total := 0
	for {
		var buf bytes.Buffer
		var last int64
		var n int
		var cps []auditlog.Checkpoint
		err := tenancy.Tx(ctx, j.DB, tenancy.ForTenant(d.Tenant), func(tx *sql.Tx) error {
			var err error
			if last, n, err = Export(ctx, tx, d.Tenant, d.LastSeq, MaxPage, &buf); err != nil || n == 0 {
				return err
			}
			cps, err = Checkpoints(ctx, tx, d.Tenant, d.LastSeq, last)
			return err
		})
		if err != nil || n == 0 {
			return total, err
		}
		day := j.now()
		if err := j.Bucket.PutObject(ctx, d.Bucket, ObjectKey(d, day, d.LastSeq+1, last, "jsonl"), "application/x-ndjson", buf.Bytes()); err != nil {
			return total, err
		}
		cb, _ := json.MarshalIndent(cps, "", " ")
		if err := j.Bucket.PutObject(ctx, d.Bucket, ObjectKey(d, day, d.LastSeq+1, last, "checkpoints.json"), "application/json", cb); err != nil {
			return total, err
		}
		if err := tenancy.Tx(ctx, j.DB, tenancy.ForTenant(d.Tenant), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE pqr.audit_destination SET last_seq = $2, last_at = now(), last_error = '' WHERE tenant_id = $1`, d.Tenant, last)
			return err
		}); err != nil {
			return total, err
		}
		d.LastSeq = last
		total += n
	}
}

func (j *Jobs) deliver(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
	var ds []Destination
	err := tenancy.Tx(ctx, j.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT tenant_id::text, bucket, prefix, last_seq FROM pqr.audit_destinations_due()`)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var d Destination
			if err := rs.Scan(&d.Tenant, &d.Bucket, &d.Prefix, &d.LastSeq); err != nil {
				return err
			}
			ds = append(ds, d)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	failed := 0
	for _, d := range ds {
		if _, err := j.Deliver(ctx, d); err != nil {
			failed++
			j.log().Warn("audit delivery failed", "tenant", d.Tenant, "err", err)
			_ = tenancy.Tx(ctx, j.DB, tenancy.ForTenant(d.Tenant), func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `UPDATE pqr.audit_destination SET last_error = left($2, 500) WHERE tenant_id = $1`, d.Tenant, err.Error())
				return err
			})
		}
	}
	j.metric(ctx, "AuditDeliveriesFailed", float64(failed))
	return nil
}
