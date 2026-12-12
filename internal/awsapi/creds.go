package awsapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Credentials are temporary or static AWS credentials.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expires         time.Time // zero for static credentials
}

// Provider returns credentials.
type Provider interface {
	Retrieve(ctx context.Context) (Credentials, error)
}

// EnvProvider reads AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and
// AWS_SESSION_TOKEN, as CI's OIDC step sets them.
type EnvProvider struct{}

// Retrieve implements Provider.
func (EnvProvider) Retrieve(context.Context) (Credentials, error) {
	c := Credentials{AccessKeyID: os.Getenv("AWS_ACCESS_KEY_ID"), SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"), SessionToken: os.Getenv("AWS_SESSION_TOKEN")}
	if c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return c, errors.New("awsapi: no credentials in the environment")
	}
	return c, nil
}

type wireCreds struct {
	Code            string
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string
	Token           string
	Expiration      time.Time
}

func (w wireCreds) creds() (Credentials, error) {
	if w.Code != "" && w.Code != "Success" {
		return Credentials{}, fmt.Errorf("awsapi: credential endpoint returned %q", w.Code)
	}
	if w.AccessKeyID == "" || w.SecretAccessKey == "" {
		return Credentials{}, errors.New("awsapi: empty credentials from endpoint")
	}
	return Credentials{w.AccessKeyID, w.SecretAccessKey, w.Token, w.Expiration}, nil
}

func getJSON(ctx context.Context, hc *http.Client, method, url string, hdr map[string]string, v any) error {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return err
	}
	for k, x := range hdr {
		req.Header.Set(k, x)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("awsapi: %s %s: HTTP %d", method, url, resp.StatusCode)
	}
	if s, ok := v.(*string); ok {
		*s = strings.TrimSpace(string(b))
		return nil
	}
	return json.Unmarshal(b, v)
}

// ContainerProvider reads ECS task-role credentials from the agent endpoint
// named by AWS_CONTAINER_CREDENTIALS_RELATIVE_URI (or _FULL_URI with an
// authorization token).
type ContainerProvider struct{ HTTP *http.Client }

// Retrieve implements Provider.
func (p ContainerProvider) Retrieve(ctx context.Context) (Credentials, error) {
	url := ""
	if rel := os.Getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"); rel != "" {
		url = "http://169.254.170.2" + rel
	} else if full := os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI"); full != "" {
		url = full
	} else {
		return Credentials{}, errors.New("awsapi: not running with an ECS task role")
	}
	hdr := map[string]string{}
	tok := os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN")
	if f := os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return Credentials{}, err
		}
		tok = strings.TrimSpace(string(b))
	}
	if tok != "" {
		hdr["Authorization"] = tok
	}
	var w wireCreds
	if err := getJSON(ctx, httpClient(p.HTTP), http.MethodGet, url, hdr, &w); err != nil {
		return Credentials{}, err
	}
	return w.creds()
}

// IMDSProvider reads EC2 instance-role credentials through IMDSv2 (session
// tokens are required on our hosts).
type IMDSProvider struct {
	HTTP     *http.Client
	Endpoint string // default http://169.254.169.254
}

// Retrieve implements Provider.
func (p IMDSProvider) Retrieve(ctx context.Context) (Credentials, error) {
	base := p.Endpoint
	if base == "" {
		base = "http://169.254.169.254"
	}
	hc := httpClient(p.HTTP)
	var token string
	if err := getJSON(ctx, hc, http.MethodPut, base+"/latest/api/token", map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "21600"}, &token); err != nil {
		return Credentials{}, err
	}
	h := map[string]string{"X-aws-ec2-metadata-token": token}
	var role string
	if err := getJSON(ctx, hc, http.MethodGet, base+"/latest/meta-data/iam/security-credentials/", h, &role); err != nil {
		return Credentials{}, err
	}
	role = strings.TrimSpace(strings.SplitN(role, "\n", 2)[0])
	if role == "" {
		return Credentials{}, errors.New("awsapi: instance has no role")
	}
	var w wireCreds
	if err := getJSON(ctx, hc, http.MethodGet, base+"/latest/meta-data/iam/security-credentials/"+role, h, &w); err != nil {
		return Credentials{}, err
	}
	return w.creds()
}

// Cached wraps a provider and refreshes five minutes before expiry.
type Cached struct {
	P   Provider
	mu  sync.Mutex
	cur Credentials
	ok  bool
}

// Retrieve implements Provider.
func (c *Cached) Retrieve(ctx context.Context) (Credentials, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ok && (c.cur.Expires.IsZero() || time.Until(c.cur.Expires) > 5*time.Minute) {
		return c.cur, nil
	}
	cr, err := c.P.Retrieve(ctx)
	if err != nil {
		return cr, err
	}
	c.cur, c.ok = cr, true
	return cr, nil
}

// DefaultProvider picks the environment, then the ECS task role, then the
// instance role, in the order the deployment uses them.
func DefaultProvider() Provider {
	switch {
	case os.Getenv("AWS_ACCESS_KEY_ID") != "":
		return &Cached{P: EnvProvider{}}
	case os.Getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") != "" || os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI") != "":
		return &Cached{P: ContainerProvider{}}
	}
	return &Cached{P: IMDSProvider{}}
}

func httpClient(h *http.Client) *http.Client {
	if h != nil {
		return h
	}
	return &http.Client{Timeout: 5 * time.Second}
}

// InstanceMetadata reads one IMDSv2 metadata path, such as "public-ipv4".
func InstanceMetadata(ctx context.Context, hc *http.Client, path string) (string, error) {
	hc = httpClient(hc)
	base := "http://169.254.169.254"
	var token string
	if err := getJSON(ctx, hc, http.MethodPut, base+"/latest/api/token", map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "300"}, &token); err != nil {
		return "", err
	}
	var v string
	err := getJSON(ctx, hc, http.MethodGet, base+"/latest/meta-data/"+strings.TrimPrefix(path, "/"), map[string]string{"X-aws-ec2-metadata-token": token}, &v)
	return strings.TrimSpace(v), err
}
