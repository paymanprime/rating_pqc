package awsapi

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Client calls AWS APIs in one region.
type Client struct {
	Region string
	Creds  Provider
	HTTP   *http.Client
	// Endpoint, if set, overrides the URL for a service ("kms", "sqs", "s3",
	// "monitoring", "route53", "secretsmanager"). Tests point it at fakes. For S3
	// the bucket is put in the path when an override is set.
	Endpoint func(service string) string
	Now      func() time.Time
}

// NewClient returns a client for region with the default credential chain.
// An empty region falls back to AWS_REGION and AWS_DEFAULT_REGION.
func NewClient(region string) *Client {
	if region == "" {
		region = os.Getenv("AWS_REGION")
	}
	if region == "" {
		region = os.Getenv("AWS_DEFAULT_REGION")
	}
	return &Client{Region: region, Creds: DefaultProvider(), HTTP: &http.Client{Timeout: 30 * time.Second}}
}

// In returns a client for another region with the same credentials, or c
// itself for "" or c's own region.
func (c *Client) In(region string) *Client {
	if region == "" || region == c.Region {
		return c
	}
	o := *c
	o.Region = region
	return &o
}

// ARNRegion is an ARN's region: "" for a bare ID, an alias name, or an ARN of
// a global service.
func ARNRegion(arn string) string {
	p := strings.SplitN(arn, ":", 6)
	if len(p) == 6 && p[0] == "arn" {
		return p[3]
	}
	return ""
}

// APIError is an error response from an AWS service.
type APIError struct {
	Service string
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("aws %s: HTTP %d %s: %s", e.Service, e.Status, e.Code, e.Message)
}

// IsCode reports whether err is an APIError with the given code.
func IsCode(err error, code string) bool {
	var e *APIError
	return errors.As(err, &e) && (e.Code == code || strings.HasSuffix(e.Code, "#"+code))
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) endpoint(service, region string) string {
	if c.Endpoint != nil {
		if e := c.Endpoint(service); e != "" {
			return e
		}
	}
	if service == "route53" {
		return "https://route53.amazonaws.com"
	}
	return "https://" + service + "." + region + ".amazonaws.com"
}

// do signs and sends a request, retrying throttling and server errors.
func (c *Client) do(ctx context.Context, service, signingRegion, method, url string, hdr http.Header, body []byte) (*http.Response, []byte, error) {
	if c.Creds == nil {
		return nil, nil, errors.New("awsapi: no credential provider")
	}
	hash := HexSHA256(body)
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-time.After(time.Duration(200<<attempt) * time.Millisecond):
			}
		}
		creds, err := c.Creds.Retrieve(ctx)
		if err != nil {
			return nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
		if err != nil {
			return nil, nil, err
		}
		for k, vs := range hdr {
			req.Header[k] = vs
		}
		Sign(req, hash, creds, service, signingRegion, c.now())
		hc := c.HTTP
		if hc == nil {
			hc = &http.Client{Timeout: 30 * time.Second}
		}
		resp, err := hc.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			lastErr = parseError(service, resp, b)
			continue
		}
		if resp.StatusCode >= 300 {
			return resp, b, parseError(service, resp, b)
		}
		return resp, b, nil
	}
	return nil, nil, lastErr
}

func parseError(service string, resp *http.Response, b []byte) error {
	e := &APIError{Service: service, Status: resp.StatusCode}
	var j struct {
		Type     string `json:"__type"`
		Code     string `json:"code"`
		Message  string `json:"message"`
		MessageU string `json:"Message"`
	}
	if json.Unmarshal(b, &j) == nil && (j.Type != "" || j.Code != "") {
		e.Code = j.Type
		if e.Code == "" {
			e.Code = j.Code
		}
		e.Message = j.Message + j.MessageU
		return e
	}
	var x struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
		Error   struct {
			Code    string `xml:"Code"`
			Message string `xml:"Message"`
		} `xml:"Error"`
	}
	if xml.Unmarshal(b, &x) == nil {
		e.Code, e.Message = x.Code+x.Error.Code, x.Message+x.Error.Message
	}
	if e.Code == "" {
		e.Code = http.StatusText(resp.StatusCode)
	}
	return e
}

// jsonCall makes an AWS JSON protocol call (KMS, Secrets Manager: 1.1; SQS: 1.0).
func (c *Client) jsonCall(ctx context.Context, service, version, target string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	hdr := http.Header{}
	hdr.Set("Content-Type", "application/x-amz-json-"+version)
	hdr.Set("X-Amz-Target", target)
	_, b, err := c.do(ctx, service, c.Region, http.MethodPost, c.endpoint(service, c.Region)+"/", hdr, body)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}
