// Package apiauth issues and checks API keys, and signs and checks webhooks.
package apiauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- API keys ----------

// Key is what we store: never the secret, only its hash.
type Key struct {
	ID      string // public, shown in the console, used to find the row
	Hash    [32]byte
	Tenant  string
	Scopes  []string // read, write
	Revoked bool
	Expires time.Time
}

// NewKey returns the token to show once, and the row to store.
// Token form: pqr_<id>_<secret>: the id is the region that made the key
// ("us" or "eu", Stage 5) and 11 random bytes in hex, 24 characters with no
// underscore; then 32 bytes of secret in base64url, which may contain one.
// Keys made before Stage 5 have 12 random bytes of id and no region.
func NewKey(region, tenant string, scopes []string, ttl time.Duration, now time.Time) (string, Key, error) {
	if region != "us" && region != "eu" {
		return "", Key{}, fmt.Errorf("apiauth: region %q", region)
	}
	var id [11]byte
	var sec [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", Key{}, err
	}
	if _, err := rand.Read(sec[:]); err != nil {
		return "", Key{}, err
	}
	e := base64.RawURLEncoding
	k := Key{ID: region + hex.EncodeToString(id[:]), Hash: sha256.Sum256(sec[:]), Tenant: tenant, Scopes: scopes, Expires: now.Add(ttl)}
	return "pqr_" + k.ID + "_" + e.EncodeToString(sec[:]), k, nil
}

// ValidID admits a key identifier of either form.
func ValidID(id string) bool {
	if len(id) != 24 {
		return false
	}
	h := id
	if id[:2] == "us" || id[:2] == "eu" {
		h = id[2:]
	}
	if _, err := hex.DecodeString(h); err != nil || strings.ToLower(h) != h {
		return false
	}
	return true
}

var ErrKey = errors.New("invalid API key")

// Authorize checks a presented token for a scope. lookup finds a key by ID.
func Authorize(token, scope string, now time.Time, lookup func(id string) (Key, bool)) (Key, error) {
	parts := strings.SplitN(token, "_", 3)
	if len(parts) != 3 || parts[0] != "pqr" {
		return Key{}, ErrKey
	}
	sec, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sec) != 32 {
		return Key{}, ErrKey
	}
	k, ok := lookup(parts[1])
	h := sha256.Sum256(sec)
	if !ok || subtle.ConstantTimeCompare(h[:], k.Hash[:]) != 1 || k.Revoked || !now.Before(k.Expires) {
		return Key{}, ErrKey
	}
	for _, s := range k.Scopes {
		if s == scope || (s == "write" && scope == "read") {
			return k, nil
		}
	}
	return Key{}, fmt.Errorf("key lacks scope %q", scope)
}

// ---------- Webhooks ----------

// Tolerance is how far a webhook's timestamp may be from the receiver's clock.
const Tolerance = 5 * time.Minute

// Sign returns the signature header for one delivery:
// "t=<unix seconds>,id=<delivery id>,v1=<hex HMAC-SHA256(secret, t.id.body)>".
// During a secret rotation the header carries one v1 per active secret.
func Sign(secrets [][]byte, id string, body []byte, now time.Time) string {
	t := strconv.FormatInt(now.Unix(), 10)
	h := "t=" + t + ",id=" + id
	for _, s := range secrets {
		m := hmac.New(sha256.New, s)
		m.Write([]byte(t + "." + id + "."))
		m.Write(body)
		h += ",v1=" + hex.EncodeToString(m.Sum(nil))
	}
	return h
}

// Replay remembers delivery IDs for twice the tolerance.
type Replay struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (r *Replay) first(id string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = map[string]time.Time{}
	}
	for k, t := range r.seen {
		if now.Sub(t) > 2*Tolerance {
			delete(r.seen, k)
		}
	}
	if _, ok := r.seen[id]; ok {
		return false
	}
	r.seen[id] = now
	return true
}

var ErrWebhook = errors.New("webhook signature invalid")

// validID admits only the delivery IDs we issue: letters, digits, "_" and
// "-". The signed string is t.id.body, so an ID holding "." could move bytes
// between the ID and the body under the same signature (and dodge the replay
// cache); this rules that out.
func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// Verify is what a receiver runs; we publish it as reference code.
func Verify(secret []byte, header string, body []byte, now time.Time, rp *Replay) error {
	var t, id string
	var sigs [][]byte
	for _, f := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(f, "=")
		switch k {
		case "t":
			t = v
		case "id":
			id = v
		case "v1":
			if b, err := hex.DecodeString(v); err == nil {
				sigs = append(sigs, b)
			}
		}
	}
	ts, err := strconv.ParseInt(t, 10, 64)
	if err != nil || !validID(id) || len(sigs) == 0 {
		return ErrWebhook
	}
	if d := now.Sub(time.Unix(ts, 0)); d > Tolerance || d < -Tolerance {
		return fmt.Errorf("%w: timestamp outside tolerance", ErrWebhook)
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(t + "." + id + "."))
	m.Write(body)
	want := m.Sum(nil)
	for _, s := range sigs {
		if hmac.Equal(s, want) {
			if rp != nil && !rp.first(id, now) {
				return fmt.Errorf("%w: replayed delivery", ErrWebhook)
			}
			return nil
		}
	}
	return ErrWebhook
}
