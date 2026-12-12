// Package export runs regulator-pack exports: a buyer asks for a pack as of
// a date; the worker builds it in the buyer's own transaction, renders each
// part, has the signing service sign the manifest with ML-DSA-65, and keeps
// the bundle in the exports bucket for the buyer to download.
package export

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/export/pack"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/store"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// KindExport builds one pack.
const KindExport = "export_pack"

// Args name the export.
type Args struct {
	Export string `json:"export"`
	Tenant string `json:"tenant"`
}

// Key is where a pack's bundle is kept, in the exports bucket (kept 400
// days, unlike the free check's reports).
func Key(tenant, export string) string {
	return "exports/" + tenant + "/" + export + "/pack.zip"
}

// Jobs is the worker's side.
type Jobs struct {
	DB      *sql.DB
	Bank    *evidence.Bank
	PDF     report.PDFRenderer
	Put     func(ctx context.Context, key, contentType string, body []byte) error
	Signers []manifest.ContextSigner // the ML-DSA-65 signing service first; an Ed25519 key may follow
	Now     func() time.Time
	Log     *slog.Logger
}

func (j *Jobs) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

// Register adds the job kind.
func (j *Jobs) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindExport] = jobq.Kind{Handler: j.run, Timeout: 10 * time.Minute, MaxAttempts: 3}
}

// Enqueue asks for an export's pack.
func Enqueue(ctx context.Context, q store.Querier, tenant, export string) error {
	_, err := jobq.Insert(ctx, q, KindExport, export, Args{Export: export, Tenant: tenant}, time.Time{})
	return err
}

func (j *Jobs) run(ctx context.Context, _ *sql.Tx, job jobq.Job) error {
	var a Args
	if err := json.Unmarshal(job.Args, &a); err != nil || a.Export == "" || a.Tenant == "" {
		return jobq.Permanent(errors.New("export: bad arguments"))
	}
	err := j.Build(ctx, a.Tenant, a.Export)
	var reason *buyerReason
	final := errors.As(err, &reason) || job.Attempt >= 3
	if err == nil || !final {
		return err
	}
	// It will not be tried again: say so on the export, for the buyer to see,
	// in words that name nothing of our infrastructure.
	msg := "the pack could not be built; we have been told and will be in touch"
	if reason != nil {
		msg = reason.msg
	}
	if j.Log != nil {
		j.Log.Error("export failed", "export", a.Export, "tenant", a.Tenant, "err", err)
	}
	_ = tenancy.Tx(ctx, j.DB, tenancy.ForTenant(a.Tenant), func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx, `UPDATE pqr.export SET state = 'failed', error = $2 WHERE id = $1 AND state = 'queued'`, a.Export, truncate(msg, 500))
		return e
	})
	return jobq.Permanent(err)
}

// buyerReason is a failure that will not change on a retry, with words the
// buyer may see.
type buyerReason struct{ msg string }

func (b *buyerReason) Error() string { return "export: " + b.msg }

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// Build makes one export's pack, as the buyer's system principal.
func (j *Jobs) Build(ctx context.Context, tenant, id string) error {
	if len(j.Signers) == 0 || j.Put == nil {
		return &buyerReason{"packs cannot be signed just now; we have been told"}
	}
	var asOf time.Time
	var state string
	var p *pack.Pack
	err := tenancy.Tx(ctx, j.DB, tenancy.ForTenant(tenant), func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT as_of, state FROM pqr.export WHERE id = $1 AND tenant_id = $2`, id, tenant).Scan(&asOf, &state); err != nil {
			return err
		}
		if state != "queued" {
			return nil
		}
		var err error
		p, err = pack.Build(ctx, tx, tenant, asOf, j.now(), j.Bank)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return jobq.Permanent(fmt.Errorf("export %s: not found", id))
	}
	if err != nil || p == nil {
		return err
	}
	files, err := pack.Files(ctx, p, j.PDF)
	if err != nil {
		return err
	}
	m := manifest.Manifest{Tenant: tenant, AsOf: asOf, Generated: p.Generated, Profile: p.Method.Profile, ProfileHash: p.ProfileHash}
	if len(p.Method.Versions) > 0 {
		m.Method = p.Method.Versions[len(p.Method.Versions)-1]
	}
	signed, err := manifest.SignWith(ctx, m, files, j.Signers...)
	if err != nil {
		return fmt.Errorf("export %s: signing: %w", id, err)
	}
	bundle, err := pack.Bundle(files, signed)
	if err != nil {
		return err
	}
	if err := j.Put(ctx, Key(tenant, id), "application/zip", bundle); err != nil {
		return err
	}
	var size int64
	for _, b := range files {
		size += int64(len(b))
	}
	ms := sha256.Sum256(signed)
	return tenancy.Tx(ctx, j.DB, tenancy.ForTenant(tenant), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE pqr.export SET state = 'ready', prefix = $2, manifest_sha256 = $3, files = $4, bytes = $5, ready_at = now()
			WHERE id = $1 AND state = 'queued'`, id, Key(tenant, id), hex.EncodeToString(ms[:]), len(files), size)
		return err
	})
}

// LambdaSigner asks the signing service, a Lambda function whose only
// permission is kms:Sign on the export key, to sign a manifest.
type LambdaSigner struct {
	C        *awsapi.Client
	Function string
}

// SignRequest and SignResponse are the signing service's wire format.
type SignRequest struct {
	Manifest   string `json:"manifest,omitempty"`   // base64 of the canonical manifest
	Checkpoint string `json:"checkpoint,omitempty"` // base64 of an audit checkpoint message (Stage 6)
}

// CheckpointResponse carries a checkpoint's signatures: ML-DSA-65 under the
// audit context, and Ed25519 beside it when the service has that key.
type CheckpointResponse struct {
	Signatures []SignResponse `json:"signatures"`
}

type SignResponse struct {
	Alg   string `json:"alg"`
	KeyID string `json:"key_id"`
	Sig   string `json:"sig"` // base64
}

// SignManifest implements manifest.ContextSigner.
func (l LambdaSigner) SignManifest(ctx context.Context, msg []byte) (manifest.Signature, error) {
	req, _ := json.Marshal(SignRequest{Manifest: base64.StdEncoding.EncodeToString(msg)})
	b, err := l.C.Invoke(ctx, l.Function, req)
	if err != nil {
		return manifest.Signature{}, err
	}
	var r SignResponse
	if err := json.Unmarshal(b, &r); err != nil {
		return manifest.Signature{}, fmt.Errorf("export: signing service: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(r.Sig)
	if err != nil || r.Alg == "" || r.KeyID == "" {
		return manifest.Signature{}, errors.New("export: signing service: malformed answer")
	}
	return manifest.Signature{Alg: r.Alg, KeyID: r.KeyID, Sig: sig}, nil
}

// SignCheckpoint asks the signing service to sign an audit checkpoint
// message (Stage 6).
func (l LambdaSigner) SignCheckpoint(ctx context.Context, msg []byte) ([]manifest.Signature, error) {
	req, _ := json.Marshal(SignRequest{Checkpoint: base64.StdEncoding.EncodeToString(msg)})
	b, err := l.C.Invoke(ctx, l.Function, req)
	if err != nil {
		return nil, err
	}
	var r CheckpointResponse
	if err := json.Unmarshal(b, &r); err != nil || len(r.Signatures) == 0 {
		return nil, errors.New("export: signing service: malformed checkpoint answer")
	}
	var out []manifest.Signature
	for _, x := range r.Signatures {
		sig, err := base64.StdEncoding.DecodeString(x.Sig)
		if err != nil || x.Alg == "" || x.KeyID == "" {
			return nil, errors.New("export: signing service: malformed checkpoint answer")
		}
		out = append(out, manifest.Signature{Alg: x.Alg, KeyID: x.KeyID, Sig: sig})
	}
	return out, nil
}
