// Package platform is the licensed data API's core (Stage 6 plan, "The data
// API for platforms"; D-1, D-2): platform keys, the transaction a
// platform's request runs in, metering, and the sender that bills each
// hour's usage through Stripe.
//
// A platform's request runs as the database role pqr_platform with the
// platform set for that transaction only (Tx); the row security policies
// on that role (migration 0014) are the second line behind the API
// service's own queries: a platform sees a supplier's graded evidence and
// the observations of its public and declared endpoints only under an
// active grant from that supplier, and never a buyer's data.
package platform

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

// KeyPrefix starts every platform key: pqd_<id>_<secret>.
const KeyPrefix = "pqd_"

// Key is a new platform key: the token is shown once; the hash is kept.
type Key struct {
	ID    string
	Token string
	Hash  [32]byte
}

// NewKey makes a key: a 24-hex identifier and 32 random bytes.
func NewKey() (Key, error) {
	id := make([]byte, 12)
	secret := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return Key{}, err
	}
	if _, err := rand.Read(secret); err != nil {
		return Key{}, err
	}
	k := Key{ID: hex.EncodeToString(id)}
	k.Token = KeyPrefix + k.ID + "_" + base64.RawURLEncoding.EncodeToString(secret)
	k.Hash = sha256.Sum256([]byte(k.Token))
	return k, nil
}

var keyRE = regexp.MustCompile(`^pqd_([0-9a-f]{24})_[A-Za-z0-9_-]{43}$`)

// ParseKey returns a token's identifier, if it has a key's shape.
func ParseKey(token string) (string, bool) {
	m := keyRE.FindStringSubmatch(token)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// Matches compares a token with a stored hash in constant time.
func Matches(token string, hash []byte) bool {
	h := sha256.Sum256([]byte(token))
	return len(hash) == 32 && subtle.ConstantTimeCompare(h[:], hash) == 1
}

var platformRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Tx runs f as the platform: the role pqr_platform, with the platform set
// for this transaction only. Nothing the application's own role may read
// is visible, only what the platform role's policies allow.
func Tx(ctx context.Context, db *sql.DB, platform string, f func(*sql.Tx) error) error {
	if !platformRE.MatchString(platform) {
		return errors.New("platform: not a platform identifier")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE pqr_platform`); err != nil {
		return err
	}
	// The other contexts are cleared, so nothing a tenant's or the
	// service's policies read carries over.
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.platform_id', $1, true), set_config('app.tenant_id', '', true),
		set_config('app.supplier_id', '', true), set_config('app.role', '', true), set_config('app.user_id', '', true)`, platform); err != nil {
		return err
	}
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

var requestRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,100}$`)

// RequestID is the metering key: the platform's Idempotency-Key when it is
// usable, or one we make.
func RequestID(header string) (string, bool) {
	h := strings.TrimSpace(header)
	if requestRE.MatchString(h) {
		return h, true
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "pqr-" + hex.EncodeToString(b), false
}

// Meter records one request in the platform's transaction. It reports
// whether the request was new: a retry with the same ID is counted once.
func Meter(ctx context.Context, tx *sql.Tx, request, route string, records int) (bool, error) {
	var fresh bool
	err := tx.QueryRowContext(ctx, `SELECT pqr.platform_meter($1, $2, $3)`, request, route, records).Scan(&fresh)
	return fresh, err
}
