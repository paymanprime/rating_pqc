// Package e4 receives the evidence container's uploads and turns a record
// that checks into grade-E4 evidence (Stage 4 plan, "Signed-handshake
// evidence"). A record is authorised by the one-time challenge it answers:
// whoever holds an unspent challenge may prove an endpoint for the supplier it
// was issued to, once. The checker spends the challenge first, so a record
// that fails cannot be tried again.
//
// What passes is stored as an observation of the endpoint, labelled
// "capability on this endpoint at this time", and compared with what our own
// probes hold wherever they reach the endpoint.
package e4

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/probe/e4tls"
	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/sshprobe"
	"github.com/paymanprime/rating_pqc/tenancy"
	"github.com/paymanprime/rating_pqc/verify/e4/wire"
)

// Versions, and how long evidence and challenges last.
const (
	UploadVersion = wire.UploadVersion
	MaxUpload     = wire.MaxUpload
	CheckerTLS    = "e4tls/1"
	CheckerSSH    = "e4ssh/1"
	// Fresh is how long passing evidence stands in for an observation; the
	// scheduler re-challenges before it lapses (Stage 4 plan, "The container").
	Fresh = 45 * 24 * time.Hour
	// TTL is a challenge's life (at most 24 hours: the table refuses more).
	TTL = 24 * time.Hour
	// Label is how every result is described: what it proves and no more.
	Label = wire.Label
)

// The wire types, for callers of this package.
type (
	Upload = wire.Upload
	Result = wire.Result
)

// Parse, SplitAddr and Endpoint are the wire package's.
var (
	Parse     = wire.Parse
	SplitAddr = wire.SplitAddr
	Endpoint  = wire.Endpoint
)

// Service checks uploads against the database.
type Service struct {
	DB    *sql.DB
	Store func(ctx context.Context, key string, body []byte) error // the raw upload, kept as the record
	Now   func() time.Time
	// Rescore asks for a supplier's ratings to be recomputed, in the same
	// transaction as the evidence.
	Rescore func(ctx context.Context, tx *sql.Tx, supplier string) error
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// ErrRefused wraps every reason a record is not accepted.
var ErrRefused = errors.New("record refused")

type binding struct {
	supplier, tenant string
	issued           time.Time
}

// spend spends a challenge for an endpoint inside tx (the service).
func spend(ctx context.Context, tx *sql.Tx, value []byte, endpoint, protocol string) (*binding, error) {
	var b binding
	var ten sql.NullString
	var proto string
	err := tx.QueryRowContext(ctx, `SELECT supplier_id::text, tenant_id::text, protocol, issued_at FROM pqr.challenge_spend($1, $2)`,
		value, endpoint).Scan(&b.supplier, &ten, &proto, &b.issued)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && proto != protocol) {
		return nil, e4tls.ErrChallenge
	}
	if err != nil {
		return nil, err
	}
	b.tenant = ten.String
	return &b, nil
}

// dbStore adapts spend to the TLS checker's Store.
type dbStore struct {
	ctx      context.Context
	tx       *sql.Tx
	endpoint string
	b        *binding
	dbErr    error // a database failure, as opposed to a refusal
}

func (d *dbStore) Consume(v [32]byte, now time.Time) (*e4tls.Challenge, error) {
	b, err := spend(d.ctx, d.tx, v[:], d.endpoint, "tls")
	if err != nil {
		if !errors.Is(err, e4tls.ErrChallenge) {
			d.dbErr = err
		}
		return nil, err
	}
	d.b = b
	return &e4tls.Challenge{Value: v, Supplier: b.supplier, Endpoint: d.endpoint, Expires: now.Add(time.Second)}, nil
}

// Check checks one upload. A refusal whose challenge was spent is stored
// with its reason; one that names no live challenge is only reported.
func (s *Service) Check(ctx context.Context, raw []byte) (*Result, error) {
	u, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	host, port, _ := SplitAddr(u.Addr, 0)
	if u.Protocol == "tls" { // the name the certificate covers, not the address dialled
		host = u.TLS.Name
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	key := "evidence/" + s.now().UTC().Format("2006/01/02") + "/" + digest + ".json"
	if s.Store != nil {
		if err := s.Store(ctx, key, raw); err != nil {
			return nil, err
		}
	}
	res := &Result{Label: Label}
	var row struct {
		b       *binding
		checker string
		obs     *monitor.Obs
		suite   any
		leaf    any
		hostKey any
		chain   []string
		offer   []string
		kex     string
		retried any
	}
	err = tenancy.Tx(ctx, s.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var cerr error
		switch u.Protocol {
		case "tls":
			row.checker = CheckerTLS
			res.Endpoint = Endpoint("tls", u.TLS.Name, port)
			st := &dbStore{ctx: ctx, tx: tx, endpoint: res.Endpoint}
			var ev *e4tls.Evidence
			ev, cerr = e4tls.Check(u.TLS, st, s.now())
			row.b = st.b
			if st.dbErr != nil {
				return st.dbErr
			}
			if cerr == nil {
				res.KEX, res.Retried = ev.Group.String(), ev.Retried
				res.Chain = ev.Chain
				row.kex, row.chain, row.retried, row.suite = res.KEX, res.Chain, ev.Retried, int(ev.Suite)
				h := sha256.Sum256(ev.Leaf.Raw)
				row.leaf = hex.EncodeToString(h[:])
				o := monitor.TLSObs("tls", ev.Group, ev.Group.String()+", TLS 1.3 (signed handshake)", monitor.KeysOf(ev.Certs))
				row.obs = &o
			}
		case "ssh":
			row.checker = CheckerSSH
			res.Endpoint = u.SSH.Endpoint
			var ev *sshprobe.Evidence
			var dbErr error
			ev, cerr = sshprobe.Check(u.SSH, func(c [16]byte, endpoint string) error {
				b, err := spend(ctx, tx, c[:], endpoint, "ssh")
				if err != nil && !errors.Is(err, e4tls.ErrChallenge) {
					dbErr = err
				}
				row.b = b
				return err
			})
			if dbErr != nil {
				return dbErr
			}
			if cerr == nil {
				res.Offer, res.KEX = ev.Offer, u.SSH.Kex
				res.HostKey = ev.HostKey.Type
				h := sha256.Sum256(u.SSH.KS)
				row.hostKey = ev.HostKey.Type + " SHA256:" + hex.EncodeToString(h[:])
				row.kex, row.offer = u.SSH.Kex, ev.Offer
				o := monitor.SSHObs(ev.Offer, ev.Strict, ev.HostKey.Type, ev.HostKey.Bits, u.SSH.VS)
				row.obs = &o
			}
		}
		if row.b == nil { // no live challenge: nothing to store against
			if cerr == nil {
				cerr = e4tls.ErrChallenge
			}
			return refusal{cerr}
		}
		res.Passed = cerr == nil
		if cerr != nil {
			res.Reason = cerr.Error()
		}
		var obs []byte
		if row.obs != nil {
			obs, _ = json.Marshal(row.obs)
			// Compared with outside probes wherever they reach the endpoint.
			var class sql.NullString
			err := tx.QueryRowContext(ctx, `SELECT st.class FROM pqr.target t JOIN pqr.observation_state st ON st.target_id = t.id
				WHERE t.host = $1 AND t.port = $2 AND t.protocol = $3`, host, port, u.Protocol).Scan(&class)
			if err == nil && class.Valid && !monitor.Failed(class.String) {
				agree := sameKex(class.String, row.obs.Class)
				res.Agrees = &agree
			} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		var outside any
		if res.Agrees != nil {
			outside = *res.Agrees
		}
		var ten any
		if row.b.tenant != "" {
			ten = row.b.tenant
		}
		var obsArg any
		if obs != nil {
			obsArg = obs
		}
		err := tx.QueryRowContext(ctx, `INSERT INTO pqr.handshake_evidence (supplier_id, tenant_id, protocol, endpoint, host, port,
			passed, reason, checker, kex, suite, retried, offer, chain, leaf_sha256, host_key, record_key, record_sha256, observation, agrees)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULLIF($10, ''), $11, $12, $13, $14, $15, $16, $17, $18, $19, $20) RETURNING id::text`,
			row.b.supplier, ten, u.Protocol, res.Endpoint, host, port, res.Passed, res.Reason, row.checker, row.kex, row.suite,
			row.retried, pgArray(row.offer), jsonList(row.chain), row.leaf, row.hostKey, key, digest, obsArg, outside).Scan(&res.ID)
		if err != nil {
			return err
		}
		if res.Passed && s.Rescore != nil {
			return s.Rescore(ctx, tx, row.b.supplier)
		}
		return nil
	})
	var r refusal
	if errors.As(err, &r) {
		return nil, fmt.Errorf("%w: %v", ErrRefused, r.error)
	}
	if err != nil {
		return nil, err
	}
	return res, nil
}

type refusal struct{ error }

// sameKex compares the key-establishment part of two observation classes
// (protocol|kex|keys): the handshake proves the group, not the browser's view
// of the chain.
func sameKex(a, b string) bool {
	pa, pb := strings.SplitN(a, "|", 3), strings.SplitN(b, "|", 3)
	if len(pa) < 2 || len(pb) < 2 {
		return a == b
	}
	if pa[0] == "ssh" { // the offer, in order
		return pa[1] == pb[1]
	}
	return pa[1] == pb[1]
}

func pgArray(xs []string) string {
	if len(xs) == 0 {
		return "{}"
	}
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(x) + `"`
	}
	return "{" + strings.Join(q, ",") + "}"
}

func jsonList(xs []string) string {
	if xs == nil {
		xs = []string{}
	}
	b, _ := json.Marshal(xs)
	return string(b)
}

// Issue draws a challenge and records it for supplier and endpoint, as the
// principal tx acts for (the supplier, a buyer, or the scheduler).
func Issue(ctx context.Context, tx *sql.Tx, supplier, protocol, host string, port int) (value []byte, endpoint string, expires time.Time, err error) {
	n := 32
	if protocol == "ssh" {
		n = 16
	} else if protocol != "tls" {
		return nil, "", time.Time{}, fmt.Errorf("protocol %q", protocol)
	}
	value = make([]byte, n)
	if _, err := rand.Read(value); err != nil {
		return nil, "", time.Time{}, err
	}
	endpoint = Endpoint(protocol, host, port)
	err = tx.QueryRowContext(ctx, `SELECT pqr.challenge_issue($1, $2, $3, $4, $5::interval)`, value, supplier, endpoint, protocol,
		fmt.Sprintf("%d seconds", int(TTL.Seconds()))).Scan(&expires)
	return value, endpoint, expires, err
}

// Command is the line a supplier runs, for a challenge.
func Command(image, protocol, host string, port int, value []byte, upload string) string {
	return fmt.Sprintf("docker run --rm %s %s %s -challenge %s -upload %s", image, protocol,
		net.JoinHostPort(host, strconv.Itoa(port)), hex.EncodeToString(value), upload)
}

// GroupName is the codec's name for a TLS group code, for pages.
func GroupName(code int) string { return hello.Group(code).String() }
