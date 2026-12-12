package connector

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- OAuth

// ClientCredentials authorizes requests with a bearer token from the
// instance's OAuth endpoint, by the client-credentials grant (plan,
// "Credentials": held in the tenant's region and scoped by the role the
// buyer's administrator grants the OAuth client's user). The token is kept
// until a minute before it expires.
type ClientCredentials struct {
	TokenURL     string // https://instance.service-now.com/oauth_token.do
	ClientID     string
	ClientSecret string
	HTTP         *http.Client
	Now          func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

func (o *ClientCredentials) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// Reset forgets the token, so the next request fetches a new one.
func (o *ClientCredentials) Reset() {
	o.mu.Lock()
	o.token = ""
	o.mu.Unlock()
}

// Authorize adds the bearer token.
func (o *ClientCredentials) Authorize(ctx context.Context, r *http.Request) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.token == "" || !o.now().Before(o.expires) {
		if err := o.fetch(ctx); err != nil {
			return err
		}
	}
	r.Header.Set("Authorization", "Bearer "+o.token)
	return nil
}

func (o *ClientCredentials) fetch(ctx context.Context) error {
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {o.ClientID}, "client_secret": {o.ClientSecret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := o.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("connector: token: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		// The body may echo the request; it is not logged.
		return fmt.Errorf("connector: the instance refused the client credentials (HTTP %d)", resp.StatusCode)
	}
	var t struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &t); err != nil || t.AccessToken == "" || !strings.EqualFold(t.TokenType, "bearer") {
		return errors.New("connector: the token endpoint's answer has no bearer token")
	}
	if strings.ContainsAny(t.AccessToken, " \r\n") {
		return errors.New("connector: the token endpoint's token is malformed")
	}
	life := time.Duration(t.ExpiresIn) * time.Second
	if life <= 0 || life > 24*time.Hour {
		life = 30 * time.Minute
	}
	o.token, o.expires = t.AccessToken, o.now().Add(life-time.Minute)
	return nil
}

// ---------------------------------------------------------------- sealing

// SealKey is the key client secrets are sealed with: derived from the
// application secret's token key, for this use only. Each stack has its own
// application secret, so a secret sealed in one region does not open in the
// other (a moved tenant's owner enters it again).
func SealKey(tokenKey []byte) []byte {
	m := hmac.New(sha256.New, tokenKey)
	m.Write([]byte("pqr/connector-secret"))
	return m.Sum(nil)
}

const sealVersion = 1

// MaxSecret bounds a client secret.
const MaxSecret = 1024

func aad(tenant, connector string) []byte {
	return []byte("pqr connector secret|" + tenant + "|" + connector)
}

// Seal encrypts a client secret with AES-256-GCM, bound to its tenant and
// connector: a sealed value copied to another row does not open.
func Seal(key []byte, tenant, connector, secret string) ([]byte, error) {
	if secret == "" || len(secret) > MaxSecret {
		return nil, errors.New("connector: a client secret is 1 to 1024 characters")
	}
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte{sealVersion}, nonce...)
	return g.Seal(out, nonce, []byte(secret), aad(tenant, connector)), nil
}

// Open decrypts a sealed client secret.
func Open(key []byte, tenant, connector string, sealed []byte) (string, error) {
	g, err := gcm(key)
	if err != nil {
		return "", err
	}
	if len(sealed) < 1+g.NonceSize()+g.Overhead() || sealed[0] != sealVersion {
		return "", errors.New("connector: the sealed secret is malformed")
	}
	n := sealed[1 : 1+g.NonceSize()]
	pt, err := g.Open(nil, n, sealed[1+g.NonceSize():], aad(tenant, connector))
	if err != nil {
		return "", errors.New("connector: the client secret does not open with this stack's key; enter it again")
	}
	return string(pt), nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("connector: the sealing key is 32 bytes")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}
