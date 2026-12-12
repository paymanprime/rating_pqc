package offline

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/probe/e4tls"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Checker is the handshake evidence's checker label for a bundle's run.
const Checker = "e4tls-offline/1"

// Service issues batches, signs them (the worker), and checks uploads.
type Service struct {
	DB *sql.DB
	// Alg is the signature a batch must carry (ML-DSA-65), and Verifier
	// checks it with the published keys: the upload repeats the bundle's
	// check, against the copy we keep.
	Alg      string
	Verifier manifest.Verifier
	Signers  []manifest.ContextSigner                                 // the worker's: the signing service
	Store    func(ctx context.Context, key string, body []byte) error // the raw upload, kept as the record
	// Rescore asks for a supplier's ratings to be recomputed, in the same
	// transaction as a buyer's (E4) evidence.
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

// KindSign signs batches and lapses those past their deadline.
const KindSign = "offline_sign"

// ErrRefused wraps every reason an upload is refused.
var ErrRefused = errors.New("upload refused")

// Issue makes a batch as p (the supplier for itself, or a buyer's analyst
// or owner for a supplier on its list) and queues its signing.
func (s *Service) Issue(ctx context.Context, p tenancy.Principal, supplier string, targets []Target, attempts, days int) (string, error) {
	operator, operatorID := "supplier", supplier
	if p.Tenant != "" {
		operator, operatorID = "buyer", p.Tenant
	}
	var id string
	err := tenancy.Tx(ctx, s.DB, p, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
			return err
		}
		b, bj, err := NewBatch(id, supplier, operator, operatorID, targets, attempts, time.Duration(days)*24*time.Hour, s.now())
		if err != nil {
			return err
		}
		var hosts []string
		var ports []int64
		var values [][]byte
		for _, t := range b.Targets {
			for _, c := range t.Challenges {
				v, _ := hex.DecodeString(c)
				hosts, ports, values = append(hosts, t.Endpoint), append(ports, int64(t.Port)), append(values, v)
			}
		}
		h := sha256.Sum256(bj)
		if _, err := tx.ExecContext(ctx, `SELECT pqr.offline_issue($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`, id, supplier, attempts, days, bj,
			hex.EncodeToString(h[:]), pq.StringArray(hosts), pq.Int64Array(ports), pq.ByteaArray(values), b.Issued); err != nil {
			return err
		}
		if _, err := jobq.Insert(ctx, tx, KindSign, "batch:"+id, struct{}{}, time.Time{}); err != nil {
			return err
		}
		return tenancy.Audit(ctx, tx, p, "onprem.issue", "offline_batch:"+id, fmt.Sprintf("%d endpoints, %d attempts, %d days", len(b.Targets), attempts, days))
	})
	return id, err
}

// Register adds the signing job.
func (s *Service) Register(q *jobq.Queue) {
	if q.Kinds == nil {
		q.Kinds = map[string]jobq.Kind{}
	}
	q.Kinds[KindSign] = jobq.Kind{Handler: s.signJob, Timeout: 5 * time.Minute}
}

// Schedule queues the hourly pass that signs what is waiting and lapses
// batches past their deadline.
func (s *Service) Schedule(ctx context.Context) error {
	now := s.now().UTC()
	_, err := jobq.Insert(ctx, s.DB, KindSign, now.Format("2006-01-02T15"), struct{}{}, now.Truncate(time.Hour).Add(7*time.Minute))
	return err
}

func (s *Service) signJob(ctx context.Context, _ *sql.Tx, _ jobq.Job) error {
	_, err := s.SignPending(ctx)
	return err
}

// SignPending signs every batch waiting for its signature, and marks those
// past their deadline lapsed.
func (s *Service) SignPending(ctx context.Context) (int, error) {
	type pending struct {
		id string
		bj []byte
	}
	var ps []pending
	err := tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE pqr.offline_batch SET state = 'lapsed' WHERE state IN ('signing', 'issued') AND deadline < now()`); err != nil {
			return err
		}
		rs, err := tx.QueryContext(ctx, `SELECT id::text, batch_json FROM pqr.offline_batch WHERE state = 'signing' ORDER BY issued_at LIMIT 100`)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var p pending
			if err := rs.Scan(&p.id, &p.bj); err != nil {
				return err
			}
			ps = append(ps, p)
		}
		return rs.Err()
	})
	if err != nil {
		return 0, err
	}
	if len(s.Signers) == 0 {
		if len(ps) > 0 && s.Log != nil {
			s.Log.Warn("offline: batches wait for a signature, and no signer is configured (PQR_EXPORT_SIGNER_FUNCTION)", "batches", len(ps))
		}
		return 0, nil
	}
	n := 0
	for _, p := range ps {
		var b Batch
		if err := json.Unmarshal(p.bj, &b); err != nil {
			return n, err
		}
		signed, err := Sign(ctx, &b, p.bj, s.Signers...)
		if err != nil {
			return n, err
		}
		err = tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE pqr.offline_batch SET signed = $2, state = 'issued' WHERE id = $1 AND state = 'signing'`, p.id, signed)
			return err
		})
		if err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// dbStore spends a batch's challenges inside the upload's transaction.
type dbStore struct {
	ctx   context.Context
	tx    *sql.Tx
	batch string
	dbErr error
}

func (d *dbStore) Consume(v [32]byte, now time.Time) (*e4tls.Challenge, error) {
	var sup, ep string
	err := d.tx.QueryRowContext(d.ctx, `SELECT supplier_id::text, endpoint FROM pqr.offline_spend($1, $2)`, d.batch, v[:]).Scan(&sup, &ep)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, e4tls.ErrChallenge
	}
	if err != nil {
		d.dbErr = err
		return nil, err
	}
	return &e4tls.Challenge{Value: v, Supplier: sup, Endpoint: ep, Expires: now.Add(time.Second)}, nil
}

// Outcome is an accepted upload.
type Outcome struct {
	Batch    string   `json:"batch"`
	Supplier string   `json:"supplier"`
	Results  []Result `json:"results"`
}

// Accept checks an upload of batch id, as uploaded by p (who must be the
// batch's operator). Refused, nothing is spent and the reason is kept on
// the batch for its operator to read.
func (s *Service) Accept(ctx context.Context, p tenancy.Principal, id string, upload []byte) (*Outcome, error) {
	log, err := Decode(upload)
	if err != nil {
		return nil, fmt.Errorf("%w: not a run log: %v", ErrRefused, err)
	}
	// The operator's view first: its own batch, as itself.
	var owned bool
	if err := tenancy.Tx(ctx, s.DB, p, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pqr.offline_batch WHERE id = $1)`, id).Scan(&owned)
	}); err != nil {
		return nil, err
	}
	if !owned {
		return nil, sql.ErrNoRows
	}
	sum := sha256.Sum256(upload)
	digest := hex.EncodeToString(sum[:])
	key := "offline/" + id + "/" + digest + ".jsonl"
	if s.Store != nil {
		if err := s.Store(ctx, key, upload); err != nil {
			return nil, err
		}
	}
	out := &Outcome{Batch: id}
	var refused error
	err = tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var bj, signed []byte
		var state, tenant string
		if err := tx.QueryRowContext(ctx, `SELECT batch_json, coalesce(signed, ''), state, supplier_id::text, coalesce(tenant_id::text, '')
			FROM pqr.offline_batch WHERE id = $1 FOR UPDATE`, id).Scan(&bj, &signed, &state, &out.Supplier, &tenant); err != nil {
			return err
		}
		switch state {
		case "signing":
			refused = errors.New("the batch is not signed yet")
			return nil
		case "accepted":
			refused = errors.New("an upload of this batch was accepted already: its challenges are spent")
			return nil
		case "lapsed":
			refused = errors.New("the upload deadline has passed")
			return nil
		}
		st := &dbStore{ctx: ctx, tx: tx, batch: id}
		// Both passes in this transaction: a refusal rolls back every spend.
		res, err := Accept(bj, signed, log, s.Alg, s.Verifier, st, s.now())
		if st.dbErr != nil {
			return st.dbErr
		}
		if err != nil {
			refused = err
			return errRollback
		}
		out.Results = res
		e4 := false
		for _, r := range res {
			if err := s.store(ctx, tx, out.Supplier, tenant, id, key, digest, r); err != nil {
				return err
			}
			e4 = e4 || (r.Grade == 4 && r.Succeeded > 0)
		}
		rj, _ := json.Marshal(res)
		if _, err := tx.ExecContext(ctx, `UPDATE pqr.offline_batch SET state = 'accepted', uploaded_at = now(), results = $2 WHERE id = $1`, id, rj); err != nil {
			return err
		}
		if e4 && s.Rescore != nil {
			return s.Rescore(ctx, tx, out.Supplier)
		}
		return nil
	})
	if errors.Is(err, errRollback) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	if refused != nil {
		_ = tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE pqr.offline_batch SET refusals = refusals + 1, last_refusal = left($2, 500) WHERE id = $1`, id, refused.Error())
			return err
		})
		return nil, fmt.Errorf("%w: %v", ErrRefused, refused)
	}
	_ = tenancy.Tx(ctx, s.DB, p, func(tx *sql.Tx) error {
		return tenancy.Audit(ctx, tx, p, "onprem.upload", "offline_batch:"+id, fmt.Sprintf("accepted: %d endpoints", len(out.Results)))
	})
	return out, nil
}

var errRollback = errors.New("rollback")

// store records one endpoint's result as handshake evidence.
func (s *Service) store(ctx context.Context, tx *sql.Tx, supplier, tenant, batch, key, digest string, r Result) error {
	var ten any
	if tenant != "" {
		ten = tenant
	}
	passed := r.Succeeded > 0
	reason := ""
	var kex, leaf, obs, suite, retried, outside any
	chain := "[]"
	if passed {
		ev := r.Evidence
		kex, suite, retried = ev.Group.String(), int(ev.Suite), ev.Retried
		h := sha256.Sum256(ev.Leaf.Raw)
		leaf = hex.EncodeToString(h[:])
		o := monitor.TLSObs("tls", ev.Group, ev.Group.String()+", TLS 1.3 (signed handshake, on premises)", monitor.KeysOf(ev.Certs))
		b, _ := json.Marshal(o)
		obs = b
		cb, _ := json.Marshal(r.Chain)
		chain = string(cb)
		// Compared with outside probes wherever they reach the endpoint.
		var class sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT st.class FROM pqr.target t JOIN pqr.observation_state st ON st.target_id = t.id
			WHERE t.host = $1 AND t.port = $2 AND t.protocol = 'tls'`, r.Endpoint, r.Port).Scan(&class)
		if err == nil && class.Valid && !monitor.Failed(class.String) {
			outside = sameKex(class.String, o.Class)
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	} else {
		reason = fmt.Sprintf("unreachable: none of %d attempts completed a handshake", r.Attempts)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO pqr.handshake_evidence (supplier_id, tenant_id, protocol, endpoint, host, port, passed, reason, checker,
		kex, suite, retried, chain, leaf_sha256, record_key, record_sha256, observation, agrees, grade, batch_id)
		VALUES ($1, $2, 'tls', $3, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)`,
		supplier, ten, r.Endpoint, r.Port, passed, reason, Checker, kex, suite, retried, chain, leaf, key, digest, obs, outside, r.Grade, batch)
	return err
}

// sameKex compares the key-establishment part of two TLS observation
// classes (protocol|kex|keys), as Stage 4's checker does: the handshake
// proves the group, not a browser's view of the chain.
func sameKex(a, b string) bool {
	pa, pb := strings.SplitN(a, "|", 3), strings.SplitN(b, "|", 3)
	if len(pa) < 2 || len(pb) < 2 {
		return a == b
	}
	return pa[1] == pb[1]
}
