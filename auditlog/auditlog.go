// Package auditlog verifies a tenant's audit-log export (Stage 6 plan,
// "Enterprise tier: the audit log and its export"): every record's hash, the
// links between records, the OCSF fields a SIEM shows against the chained
// ones, and the signed checkpoints. The database computes the chain (the
// audit schema, migration 0012); this package recomputes it independently,
// so the two must agree byte for byte. It is the verifier we publish, and
// uses only the standard library.
package auditlog

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"
)

// Version names the canonical form.
const Version = "pqr-audit/1"

// TimeFormat is the chained time: UTC with microseconds, whatever the
// database session's settings.
const TimeFormat = "2006-01-02T15:04:05.000000Z"

// PlatformChain is the chain of records that concern no tenant.
const PlatformChain = "00000000-0000-0000-0000-000000000000"

// Record is one chained record.
type Record struct {
	Seq      int64
	At       time.Time
	Tenant   string
	Supplier string // empty when the record concerns no supplier
	Actor    string
	Action   string
	Object   string
	Detail   string
	Prev     []byte
	Hash     []byte
}

func field(b *bytes.Buffer, v string) {
	b.WriteString(strconv.Itoa(len(v)))
	b.WriteByte(':')
	b.WriteString(v)
	b.WriteByte(';')
}

// Canon is the record's canonical bytes, as audit.canon builds them: each
// field as its byte length, a colon, the value and a semicolon, so no value
// can move into its neighbour.
func Canon(r Record) []byte {
	var b bytes.Buffer
	for _, v := range []string{Version, strconv.FormatInt(r.Seq, 10), r.At.UTC().Format(TimeFormat), r.Tenant, r.Supplier,
		r.Actor, r.Action, r.Object, r.Detail} {
		field(&b, v)
	}
	return b.Bytes()
}

// HashOf is SHA-256 over the previous record's hash and the canonical bytes.
func HashOf(prev []byte, r Record) []byte {
	h := sha256.New()
	h.Write(prev)
	h.Write(Canon(r))
	return h.Sum(nil)
}

// Genesis is what a tenant's first record follows: 32 zero bytes.
var Genesis = make([]byte, 32)

// Checkpoint is a signed statement that a tenant's chain had this head.
type Checkpoint struct {
	Tenant   string    `json:"tenant_id"`
	Seq      int64     `json:"seq"`
	Hash     string    `json:"hash"`
	SignedAt time.Time `json:"signed_at"`
	Alg      string    `json:"alg"`
	KeyID    string    `json:"key_id"`
	Sig      []byte    `json:"sig"`
}

// CheckpointFormat names a checkpoint message.
const CheckpointFormat = "pqr-audit-checkpoint/1"

// CheckpointMessage is what the signing service signs.
func CheckpointMessage(c Checkpoint) []byte {
	var b bytes.Buffer
	for _, v := range []string{CheckpointFormat, c.Tenant, strconv.FormatInt(c.Seq, 10), c.Hash, c.SignedAt.UTC().Format(TimeFormat)} {
		field(&b, v)
	}
	return b.Bytes()
}

// ParseCheckpointMessage reads a checkpoint message back, so that the
// signing service signs nothing else.
func ParseCheckpointMessage(msg []byte) (Checkpoint, error) {
	bad := fmt.Errorf("not a %s message", CheckpointFormat)
	orig, rest := msg, msg
	var vals []string
	for len(rest) > 0 && len(vals) < 6 {
		i := bytes.IndexByte(rest, ':')
		if i <= 0 || i > 6 {
			return Checkpoint{}, bad
		}
		n, err := strconv.Atoi(string(rest[:i]))
		if err != nil || n < 0 || len(rest) < i+n+2 || rest[i+1+n] != ';' {
			return Checkpoint{}, bad
		}
		vals = append(vals, string(rest[i+1:i+1+n]))
		rest = rest[i+2+n:]
	}
	if len(vals) != 5 || len(rest) != 0 || vals[0] != CheckpointFormat || len(vals[1]) != 36 {
		return Checkpoint{}, bad
	}
	seq, err := strconv.ParseInt(vals[2], 10, 64)
	if err != nil || seq < 1 {
		return Checkpoint{}, bad
	}
	if h, err := hex.DecodeString(vals[3]); err != nil || len(h) != 32 {
		return Checkpoint{}, bad
	}
	at, err := time.Parse(TimeFormat, vals[4])
	if err != nil {
		return Checkpoint{}, bad
	}
	c := Checkpoint{Tenant: vals[1], Seq: seq, Hash: vals[3], SignedAt: at}
	// Only the canonical encoding: what is signed is exactly what is parsed.
	if !bytes.Equal(CheckpointMessage(c), orig) {
		return Checkpoint{}, bad
	}
	return c, nil
}

// Anchor is where an export starts: the genesis, or the last hash the
// receiver verified in an earlier export.
type Anchor struct {
	Seq  int64
	Hash []byte
}

// Report is what a verification found.
type Report struct {
	Records       int
	First, Last   int64
	Checkpoints   int   // checkpoints that matched a record in the export
	SignedThrough int64 // highest seq covered by a valid checkpoint
	Unsigned      int   // records after it, chained but not yet signed
	Head          []byte
}

type ocsf struct {
	ClassUID int    `json:"class_uid"`
	Time     int64  `json:"time"`
	Message  string `json:"message"`
	Actor    struct {
		User struct {
			UID string `json:"uid"`
		} `json:"user"`
	} `json:"actor"`
	API struct {
		Operation string `json:"operation"`
	} `json:"api"`
	Resources []struct {
		UID string `json:"uid"`
	} `json:"resources"`
	Unmapped struct {
		A *struct {
			V        string  `json:"v"`
			Seq      int64   `json:"seq"`
			At       string  `json:"at"`
			Tenant   string  `json:"tenant_id"`
			Supplier *string `json:"supplier_id"`
			Actor    string  `json:"actor"`
			Action   string  `json:"action"`
			Object   string  `json:"object"`
			Detail   string  `json:"detail"`
			Prev     string  `json:"prev"`
			Hash     string  `json:"hash"`
		} `json:"pqr_audit"`
	} `json:"unmapped"`
}

// Parse reads one exported line and checks that the OCSF fields a SIEM
// shows agree with the chained fields, so neither can be edited alone.
func Parse(line []byte) (Record, error) {
	var o ocsf
	if err := json.Unmarshal(line, &o); err != nil {
		return Record{}, err
	}
	a := o.Unmapped.A
	if o.ClassUID != 6003 || a == nil || a.V != Version {
		return Record{}, fmt.Errorf("not a %s API Activity record", Version)
	}
	at, err := time.Parse(TimeFormat, a.At)
	if err != nil {
		return Record{}, err
	}
	r := Record{Seq: a.Seq, At: at, Tenant: a.Tenant, Actor: a.Actor, Action: a.Action, Object: a.Object, Detail: a.Detail}
	if a.Supplier != nil {
		r.Supplier = *a.Supplier
	}
	if r.Prev, err = hex.DecodeString(a.Prev); err != nil {
		return r, err
	}
	if r.Hash, err = hex.DecodeString(a.Hash); err != nil {
		return r, err
	}
	if o.Time != at.UnixMilli() || o.Actor.User.UID != a.Actor || o.API.Operation != a.Action || o.Message != a.Detail ||
		len(o.Resources) != 1 || o.Resources[0].UID != a.Object {
		return r, fmt.Errorf("seq %d: OCSF fields disagree with the chained record", a.Seq)
	}
	return r, nil
}

// Verifier checks one checkpoint signature with a published key.
type Verifier func(alg, keyID string, msg, sig []byte) bool

// Verify checks an export of one tenant's records from anchor onwards, and
// every checkpoint of that tenant that falls inside it.
func Verify(export io.Reader, tenant string, anchor Anchor, cps []Checkpoint, v Verifier) (*Report, error) {
	sc := bufio.NewScanner(export)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	rep := &Report{First: anchor.Seq + 1, Last: anchor.Seq, SignedThrough: anchor.Seq, Head: anchor.Hash}
	prev, seq := anchor.Hash, anchor.Seq
	if len(prev) != 32 {
		return rep, fmt.Errorf("the anchor's hash has %d bytes, not 32", len(prev))
	}
	hashes := map[int64]string{}
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		r, err := Parse(sc.Bytes())
		if err != nil {
			return rep, err
		}
		switch {
		case r.Tenant != tenant:
			return rep, fmt.Errorf("seq %d belongs to another tenant", r.Seq)
		case r.Seq != seq+1:
			return rep, fmt.Errorf("expected seq %d, found %d: records missing or out of order", seq+1, r.Seq)
		case !bytes.Equal(r.Prev, prev):
			return rep, fmt.Errorf("seq %d: does not link to the record before it", r.Seq)
		case !bytes.Equal(HashOf(prev, r), r.Hash):
			return rep, fmt.Errorf("seq %d: hash does not match its contents", r.Seq)
		}
		prev, seq = r.Hash, r.Seq
		hashes[r.Seq] = hex.EncodeToString(r.Hash)
		rep.Records++
		rep.Last = r.Seq
	}
	if err := sc.Err(); err != nil {
		return rep, err
	}
	rep.Head = prev
	for _, c := range cps {
		if c.Tenant != tenant || c.Seq <= anchor.Seq || c.Seq > rep.Last {
			continue
		}
		if !v(c.Alg, c.KeyID, CheckpointMessage(c), c.Sig) {
			return rep, fmt.Errorf("checkpoint at seq %d (%s): signature does not verify", c.Seq, c.Alg)
		}
		if hashes[c.Seq] != c.Hash {
			return rep, fmt.Errorf("checkpoint at seq %d: signed hash differs from the exported record; history was rewritten", c.Seq)
		}
		rep.Checkpoints++
		if c.Seq > rep.SignedThrough {
			rep.SignedThrough = c.Seq
		}
	}
	rep.Unsigned = int(rep.Last - rep.SignedThrough)
	return rep, nil
}
