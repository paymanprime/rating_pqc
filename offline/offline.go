// Package offline is the on-premises verifier (Stage 6 plan, "The
// on-premises verifier"; O-1): a signed batch of challenges that runs
// inside a network we cannot reach, a hash-chained run log, and the checks
// we apply when the log is uploaded.
//
// What an accepted upload proves: for each endpoint, a server holding a key
// valid for that name completed a TLS 1.3 handshake with a ClientHello whose
// random we issued, after we issued it, with the group and certificate chain
// recorded. What it cannot prove: that the operator ran each challenge only
// once. That is why every challenge must be accounted for, why disagreeing
// attempts count at their worst, and why the grade depends on who ran it.
package offline

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/probe/e4tls"
	"github.com/paymanprime/rating_pqc/probe/hello"
)

const (
	BatchFormat = "pqr-offline-batch/1"
	LogFormat   = "pqr-offline-log/1"
	Purpose     = "offline-batch/1" // the manifest's Method: a batch signature is never an export's
	Grace       = 7 * 24 * time.Hour
	MaxTTL      = 14 * 24 * time.Hour
	MaxTargets  = 500
	MaxAttempts = 5
	// MaxLog bounds an upload: 500 endpoints, five attempts, ~4 KB a record.
	MaxLog = 16 << 20
)

type Target struct {
	Endpoint   string   `json:"endpoint"`   // name in SNI and the certificate
	Port       int      `json:"port"`       // the endpoint's port, as listed
	Addr       string   `json:"addr"`       // host:port inside the operator's network
	Challenges []string `json:"challenges"` // hex; one per attempt
}

type Batch struct {
	Format     string    `json:"format"`
	ID         string    `json:"id"`
	Supplier   string    `json:"supplier"`
	Operator   string    `json:"operator"` // buyer or supplier
	OperatorID string    `json:"operator_id"`
	Issued     time.Time `json:"issued"`
	Expires    time.Time `json:"expires"`
	Targets    []Target  `json:"targets"`
}

// Deadline is the last moment an upload is accepted.
func (b *Batch) Deadline() time.Time { return b.Expires.Add(Grace) }

// NewBatch draws attempts challenges for each target. id is the batch's
// identifier (the database's, in production).
func NewBatch(id, supplier, operator, operatorID string, targets []Target, attempts int, ttl time.Duration, now time.Time) (*Batch, []byte, error) {
	if operator != "buyer" && operator != "supplier" {
		return nil, nil, errors.New("operator is buyer or supplier")
	}
	if len(targets) == 0 || len(targets) > MaxTargets || attempts < 1 || attempts > MaxAttempts || ttl <= 0 || ttl > MaxTTL {
		return nil, nil, errors.New("a batch has 1 to 500 endpoints, 1 to 5 attempts each, and runs for at most 14 days")
	}
	b := &Batch{Format: BatchFormat, ID: id, Supplier: supplier, Operator: operator, OperatorID: operatorID,
		Issued: now.UTC().Truncate(time.Second), Expires: now.Add(ttl).UTC().Truncate(time.Second)}
	seen := map[string]bool{}
	for _, t := range targets {
		t.Endpoint = strings.ToLower(t.Endpoint)
		if t.Port == 0 {
			t.Port = 443
		}
		if t.Addr == "" {
			t.Addr = fmt.Sprintf("%s:%d", t.Endpoint, t.Port)
		}
		k := fmt.Sprintf("%s:%d", t.Endpoint, t.Port)
		if seen[k] {
			return nil, nil, fmt.Errorf("%s is listed twice", k)
		}
		seen[k] = true
		t.Challenges = nil
		for i := 0; i < attempts; i++ {
			var v [32]byte
			if _, err := rand.Read(v[:]); err != nil {
				return nil, nil, err
			}
			t.Challenges = append(t.Challenges, hex.EncodeToString(v[:]))
		}
		b.Targets = append(b.Targets, t)
	}
	j, err := json.MarshalIndent(b, "", " ")
	return b, j, err
}

// Manifest is what a batch's signature covers.
func Manifest(b *Batch) manifest.Manifest {
	return manifest.Manifest{Tenant: b.OperatorID, AsOf: b.Issued, Generated: b.Issued, Method: Purpose}
}

// Files are the signed files: the batch alone.
func Files(batchJSON []byte) map[string][]byte { return map[string][]byte{"batch.json": batchJSON} }

// Sign signs a batch with the signing service (the worker).
func Sign(ctx context.Context, b *Batch, batchJSON []byte, signers ...manifest.ContextSigner) ([]byte, error) {
	return manifest.SignWith(ctx, Manifest(b), Files(batchJSON), signers...)
}

// Open checks the batch's signature; the bundle refuses to run a batch that
// fails, and the upload check repeats it.
func Open(batchJSON, signed []byte, alg string, v manifest.Verifier) (*Batch, error) {
	m, err := manifest.Verify(signed, Files(batchJSON), alg, v)
	if err != nil {
		return nil, fmt.Errorf("batch: %w", err)
	}
	if m.Method != Purpose {
		return nil, errors.New("batch: signature is not for an offline batch")
	}
	var b Batch
	if err := json.Unmarshal(batchJSON, &b); err != nil || b.Format != BatchFormat {
		return nil, errors.New("batch: not a " + BatchFormat)
	}
	if b.OperatorID != m.Tenant {
		return nil, errors.New("batch: signed for another operator")
	}
	return &b, nil
}

type Entry struct {
	N         int           `json:"n"`
	Endpoint  string        `json:"endpoint"`
	Challenge string        `json:"challenge"`
	At        time.Time     `json:"at"` // operator's clock, informational
	Status    string        `json:"status"`
	Error     string        `json:"error,omitempty"`
	Record    *e4tls.Record `json:"record,omitempty"`
	Prev      string        `json:"prev"`
	Hash      string        `json:"hash"`
}

// Genesis is the hash the log's first entry follows: it covers the batch.
func Genesis(batchJSON []byte, id string) string {
	h := sha256.Sum256(batchJSON)
	g := sha256.Sum256([]byte(LogFormat + "\x00" + id + "\x00" + hex.EncodeToString(h[:])))
	return hex.EncodeToString(g[:])
}

// Link is an entry's hash: over the previous hash and the entry without its
// own links.
func Link(prev string, e Entry) string {
	e.Prev, e.Hash = "", ""
	b, _ := json.Marshal(e)
	h := sha256.Sum256(append([]byte(prev), b...))
	return hex.EncodeToString(h[:])
}

// Prover runs one evidence handshake; e4tls.Prove in the bundle.
type Prover func(addr, name string, challenge [32]byte) (*e4tls.Record, error)

// Run is the bundle: every challenge, in batch order, into a chained log.
func Run(b *Batch, batchJSON []byte, prove Prover, clock func() time.Time) []Entry {
	var log []Entry
	prev := Genesis(batchJSON, b.ID)
	for _, t := range b.Targets {
		for _, c := range t.Challenges {
			var v [32]byte
			_, _ = hex.Decode(v[:], []byte(c))
			e := Entry{N: len(log) + 1, Endpoint: t.Endpoint, Challenge: c, At: clock().UTC(), Status: "ok"}
			if r, err := prove(t.Addr, t.Endpoint, v); err != nil {
				e.Status, e.Error = "failed", err.Error()
			} else {
				e.Record = r
			}
			e.Prev = prev
			e.Hash = Link(prev, e)
			prev = e.Hash
			log = append(log, e)
		}
	}
	return log
}

// Result is one endpoint's outcome from an accepted upload.
type Result struct {
	Endpoint  string          `json:"endpoint"`
	Port      int             `json:"port"`
	Attempts  int             `json:"attempts"`
	Succeeded int             `json:"succeeded"`
	Group     hello.Group     `json:"-"`
	GroupName string          `json:"group,omitempty"` // the worst group any successful attempt negotiated
	Chain     []string        `json:"chain,omitempty"`
	Grade     int             `json:"grade"` // 4 when the buyer ran the bundle, 3 when the supplier did
	Evidence  *e4tls.Evidence `json:"-"`     // the attempt the result reports
}

func hybrid(g hello.Group) bool {
	return g == hello.X25519MLKEM768 || g == hello.SecP256r1MLKEM768 || g == hello.SecP384r1MLKEM1024
}

// Structure is the first pass, before anything is spent: the chain from
// the batch, every challenge exactly once, each under its own endpoint,
// each record answering its own challenge.
func Structure(b *Batch, batchJSON []byte, log []Entry) error {
	owner := map[string]string{} // challenge -> endpoint
	for _, t := range b.Targets {
		for _, c := range t.Challenges {
			owner[c] = t.Endpoint
		}
	}
	prev := Genesis(batchJSON, b.ID)
	seen := map[string]bool{}
	for i, e := range log {
		if e.N != i+1 || e.Prev != prev || Link(prev, e) != e.Hash {
			return fmt.Errorf("log entry %d: chain broken", i+1)
		}
		prev = e.Hash
		ep, ok := owner[e.Challenge]
		switch {
		case !ok:
			return fmt.Errorf("log entry %d: challenge not in this batch", e.N)
		case seen[e.Challenge]:
			return fmt.Errorf("log entry %d: challenge used twice", e.N)
		case ep != e.Endpoint:
			return fmt.Errorf("log entry %d: challenge belongs to %s, not %s", e.N, ep, e.Endpoint)
		case e.Status != "ok" && e.Status != "failed":
			return fmt.Errorf("log entry %d: status %q", e.N, e.Status)
		case e.Status == "ok" && (e.Record == nil || hex.EncodeToString(e.Record.Challenge[:]) != e.Challenge):
			return fmt.Errorf("log entry %d: record does not answer its challenge", e.N)
		}
		seen[e.Challenge] = true
	}
	if len(seen) != len(owner) {
		var missing []string
		for c, ep := range owner {
			if !seen[c] {
				missing = append(missing, ep)
			}
		}
		sort.Strings(missing)
		return fmt.Errorf("%d challenges not accounted for (endpoints %v)", len(owner)-len(seen), missing)
	}
	return nil
}

// Accept checks an uploaded log against its batch and consumes its
// challenges from store. Production runs it in one transaction, so a
// failure spends nothing.
func Accept(batchJSON, signed []byte, log []Entry, alg string, v manifest.Verifier, store e4tls.Store, now time.Time) ([]Result, error) {
	b, err := Open(batchJSON, signed, alg, v)
	if err != nil {
		return nil, err
	}
	if now.After(b.Deadline()) {
		return nil, fmt.Errorf("upload after the deadline %s", b.Deadline().Format(time.DateOnly))
	}
	if err := Structure(b, batchJSON, log); err != nil {
		return nil, err
	}
	// Second pass: the handshakes.
	res := map[string]*Result{}
	port := map[string]int{}
	for _, t := range b.Targets {
		port[t.Endpoint] = t.Port
	}
	for _, e := range log {
		r := res[e.Endpoint]
		if r == nil {
			r = &Result{Endpoint: e.Endpoint, Port: port[e.Endpoint], Grade: map[string]int{"buyer": 4, "supplier": 3}[b.Operator]}
			res[e.Endpoint] = r
		}
		r.Attempts++
		if e.Status != "ok" {
			continue
		}
		ev, err := e4tls.Check(e.Record, store, now)
		if err != nil {
			return nil, fmt.Errorf("log entry %d (%s): %w", e.N, e.Endpoint, err)
		}
		// Attempts that disagree count at their worst.
		if r.Succeeded == 0 || (hybrid(r.Group) && !hybrid(ev.Group)) {
			r.Group, r.Chain, r.Evidence = ev.Group, ev.Chain, ev
			r.GroupName = ev.Group.String()
		}
		r.Succeeded++
	}
	var out []Result
	for _, t := range b.Targets {
		out = append(out, *res[t.Endpoint])
	}
	return out, nil
}

// Encode and Decode are the log's file form: one entry per line.
func Encode(log []Entry) []byte {
	var b bytes.Buffer
	for _, e := range log {
		j, _ := json.Marshal(e)
		b.Write(append(j, '\n'))
	}
	return b.Bytes()
}

func Decode(b []byte) ([]Entry, error) {
	if len(b) > MaxLog {
		return nil, fmt.Errorf("the log is over %d MB", MaxLog>>20)
	}
	var log []Entry
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		if len(bytes.TrimSpace(l)) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(l, &e); err != nil {
			return nil, err
		}
		log = append(log, e)
		if len(log) > MaxTargets*MaxAttempts {
			return nil, errors.New("more entries than any batch has")
		}
	}
	return log, nil
}

// Issuer is the in-memory issuer the tests and the bundle's self-test use.
type Issuer struct {
	Store  *e4tls.Memory
	Signer manifest.Signer
}

// Issue makes and signs a batch, recording its challenges in the store
// until the upload deadline.
func (is *Issuer) Issue(supplier, operator, operatorID string, targets []Target, attempts int, ttl time.Duration, now time.Time) (batchJSON, signed []byte, err error) {
	var id [16]byte
	_, _ = rand.Read(id[:])
	b, bj, err := NewBatch(hex.EncodeToString(id[:]), supplier, operator, operatorID, targets, attempts, ttl, now)
	if err != nil {
		return nil, nil, err
	}
	for _, t := range b.Targets {
		for _, c := range t.Challenges {
			var v [32]byte
			_, _ = hex.Decode(v[:], []byte(c))
			is.Store.Issue(e4tls.Challenge{Value: v, Supplier: supplier, Endpoint: t.Endpoint, Expires: b.Deadline()})
		}
	}
	signed, err = manifest.Sign(Manifest(b), Files(bj), is.Signer)
	return bj, signed, err
}
