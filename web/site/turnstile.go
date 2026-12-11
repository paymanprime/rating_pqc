package site

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SiteverifyURL is Cloudflare Turnstile's server-side validation endpoint.
const SiteverifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

// Turnstile validates form tokens server-side. Tokens are valid for 300
// seconds and once only; Siteverify itself refuses a replayed token
// ("timeout-or-duplicate").
type Turnstile struct {
	Secret   string
	Hostname string // the hostname a token must have been issued for; empty skips the check
	URL      string // default SiteverifyURL
	HTTP     *http.Client
}

// Errors from Verify.
var (
	// ErrTurnstileUnavailable: Siteverify could not be reached. The plan
	// says checks are refused and the page says so.
	ErrTurnstileUnavailable = errors.New("our bot check is not answering, so we cannot accept checks just now; please try again in a few minutes")
	ErrTurnstileFailed      = errors.New("the bot check did not pass; please try again")
)

// Verify returns nil if the token is valid for this site and has not been used.
func (t *Turnstile) Verify(ctx context.Context, token, remoteIP string) error {
	if token == "" || len(token) > 2048 {
		return ErrTurnstileFailed
	}
	u := t.URL
	if u == "" {
		u = SiteverifyURL
	}
	c := t.HTTP
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	form := url.Values{"secret": {t.Secret}, "response": {token}}
	if remoteIP != "" {
		form.Set("remoteip", remoteIP)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("%w (%v)", ErrTurnstileUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w (HTTP %d)", ErrTurnstileUnavailable, resp.StatusCode)
	}
	var out struct {
		Success  bool     `json:"success"`
		Hostname string   `json:"hostname"`
		Errors   []string `json:"error-codes"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return fmt.Errorf("%w (%v)", ErrTurnstileUnavailable, err)
	}
	for _, e := range out.Errors {
		if e == "internal-error" || e == "invalid-input-secret" || e == "missing-input-secret" {
			return fmt.Errorf("%w (%s)", ErrTurnstileUnavailable, e)
		}
	}
	if !out.Success {
		return fmt.Errorf("%w (%s)", ErrTurnstileFailed, strings.Join(out.Errors, ","))
	}
	if t.Hostname != "" && !strings.EqualFold(out.Hostname, t.Hostname) {
		return fmt.Errorf("%w (token issued for %q)", ErrTurnstileFailed, out.Hostname)
	}
	return nil
}
