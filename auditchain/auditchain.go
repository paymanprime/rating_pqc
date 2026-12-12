// Package auditchain is the platform's side of the Stage 6 audit log (plan,
// "Enterprise tier: the audit log and its export"): the OCSF export of a
// tenant's chain, its signed checkpoints, and the jobs that sign heads
// hourly, check every chain nightly, and write each Enterprise tenant's new
// records to its own bucket daily. The database builds the chain (migration
// 0012); package auditlog is the verifier we publish.
package auditchain

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/paymanprime/rating_pqc/auditlog"
)

// LegacyChain is the tenant field of the closed Stage 3 log's checkpoint.
const LegacyChain = "ffffffff-ffff-ffff-ffff-ffffffffffff"

// Querier is a transaction or connection acting as a principal.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// MaxPage bounds one export page.
const MaxPage = 10000

// Export writes one page of a tenant's chain, after seq after, as OCSF API
// Activity JSON lines (audit.ocsf), and returns the last seq written.
func Export(ctx context.Context, q Querier, tenant string, after int64, limit int, w io.Writer) (last int64, n int, err error) {
	if limit <= 0 || limit > MaxPage {
		limit = MaxPage
	}
	rs, err := q.QueryContext(ctx, `SELECT l.seq, audit.ocsf(l) FROM audit.log l WHERE l.tenant_id = $1 AND l.seq > $2
		ORDER BY l.seq LIMIT $3`, tenant, after, limit)
	if err != nil {
		return after, 0, err
	}
	defer rs.Close()
	bw := bufio.NewWriter(w)
	last = after
	for rs.Next() {
		var line string
		if err := rs.Scan(&last, &line); err != nil {
			return last, n, err
		}
		if _, err := bw.WriteString(line + "\n"); err != nil {
			return last, n, err
		}
		n++
	}
	if err := rs.Err(); err != nil {
		return last, n, err
	}
	return last, n, bw.Flush()
}

// Checkpoints are a tenant's signed checkpoints with seq in (after, through].
func Checkpoints(ctx context.Context, q Querier, tenant string, after, through int64) ([]auditlog.Checkpoint, error) {
	rs, err := q.QueryContext(ctx, `SELECT seq, hash, signed_at, alg, key_id, sig FROM audit.checkpoint
		WHERE tenant_id = $1 AND seq > $2 AND seq <= $3 ORDER BY seq, alg`, tenant, after, through)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := []auditlog.Checkpoint{}
	for rs.Next() {
		c := auditlog.Checkpoint{Tenant: tenant}
		var h []byte
		if err := rs.Scan(&c.Seq, &h, &c.SignedAt, &c.Alg, &c.KeyID, &c.Sig); err != nil {
			return nil, err
		}
		c.Hash = hex.EncodeToString(h)
		c.SignedAt = c.SignedAt.UTC().Truncate(time.Microsecond)
		out = append(out, c)
	}
	return out, rs.Err()
}

// Anchor is the record at seq, for an export that starts after it: the
// genesis for 0.
func Anchor(ctx context.Context, q Querier, tenant string, seq int64) (auditlog.Anchor, error) {
	if seq == 0 {
		return auditlog.Anchor{Hash: auditlog.Genesis}, nil
	}
	var h []byte
	err := q.QueryRowContext(ctx, `SELECT hash FROM audit.log WHERE tenant_id = $1 AND seq = $2`, tenant, seq).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return auditlog.Anchor{}, fmt.Errorf("auditchain: tenant %s has no record %d", tenant, seq)
	}
	return auditlog.Anchor{Seq: seq, Hash: h}, err
}

// Head is a chain's latest record.
type Head struct {
	Seq      int64
	Hash     string
	At       time.Time
	Signed   int64 // the latest seq with a checkpoint
	SignedAt time.Time
}

// HeadOf reads a tenant's head as its owner sees it.
func HeadOf(ctx context.Context, q Querier, tenant string) (Head, error) {
	var h Head
	var hash []byte
	var at, sat sql.NullTime
	var signed sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT coalesce(max(l.seq), 0), (SELECT hash FROM audit.log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1),
		max(l.at), (SELECT max(seq) FROM audit.checkpoint WHERE tenant_id = $1), (SELECT max(signed_at) FROM audit.checkpoint WHERE tenant_id = $1)
		FROM audit.log l WHERE l.tenant_id = $1`, tenant).Scan(&h.Seq, &hash, &at, &signed, &sat)
	if err != nil {
		return h, err
	}
	h.Hash, h.At, h.Signed, h.SignedAt = hex.EncodeToString(hash), at.Time, signed.Int64, sat.Time
	return h, nil
}

// Sig is one signature over a checkpoint message.
type Sig struct {
	Alg   string `json:"alg"`
	KeyID string `json:"key_id"`
	Sig   []byte `json:"sig"`
}

// Signer signs checkpoint messages: the signing service in production
// (ML-DSA-65 under the audit context, and Ed25519 beside it), an Ed25519 key
// in tests.
type Signer interface {
	SignCheckpoint(ctx context.Context, msg []byte) ([]Sig, error)
}

// Ed25519Signer signs with a local key (tests and local runs).
type Ed25519Signer struct {
	Key   ed25519.PrivateKey
	Label string
}

// KeyID names the key as the published keys file does: label:first 8 bytes
// of SHA-256 over the public key, in hex.
func (s Ed25519Signer) KeyID() string {
	pk := s.Key.Public().(ed25519.PublicKey)
	h := sha256.Sum256(pk)
	return s.Label + ":" + hex.EncodeToString(h[:8])
}

// SignCheckpoint signs a checkpoint message, and nothing else.
func (s Ed25519Signer) SignCheckpoint(_ context.Context, msg []byte) ([]Sig, error) {
	if _, err := auditlog.ParseCheckpointMessage(msg); err != nil {
		return nil, err
	}
	return []Sig{{Alg: "Ed25519", KeyID: s.KeyID(), Sig: ed25519.Sign(s.Key, msg)}}, nil
}

// Verifier verifies an Ed25519Signer's checkpoints.
func (s Ed25519Signer) Verifier() auditlog.Verifier {
	pk := s.Key.Public().(ed25519.PublicKey)
	id := s.KeyID()
	return func(alg, keyID string, msg, sig []byte) bool {
		return alg == "Ed25519" && keyID == id && ed25519.Verify(pk, msg, sig)
	}
}
