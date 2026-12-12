package awsapi

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// PostForm is a browser form that uploads one object straight to S3 (SigV4
// POST policy). The page renders URL as the form's action and Fields as
// hidden inputs, followed by the file input, which S3 requires last.
type PostForm struct {
	URL    string
	Fields map[string]string
	Expiry time.Time
}

// PostPolicy limits one upload.
type PostPolicy struct {
	Bucket      string
	Key         string        // exactly this key
	MaxBytes    int64         // content-length-range upper bound
	KMSKeyARN   string        // the object is encrypted with this key; empty: the bucket default
	Expires     time.Duration // the form is good for this long
	RedirectURL string        // success_action_redirect: back to our site with bucket, key and etag
}

// PresignPost signs a POST policy with the client's credentials. The policy
// pins the bucket, the exact key, the size range, the encryption and the
// redirect, so the form cannot be reused for anything else.
func (c *Client) PresignPost(ctx context.Context, p PostPolicy) (PostForm, error) {
	if p.Bucket == "" || p.Key == "" || p.MaxBytes <= 0 || p.Expires <= 0 {
		return PostForm{}, errors.New("awsapi: incomplete post policy")
	}
	cr, err := c.Creds.Retrieve(ctx)
	if err != nil {
		return PostForm{}, err
	}
	now := c.now().UTC()
	date := now.Format("20060102")
	cred := cr.AccessKeyID + "/" + date + "/" + c.Region + "/s3/aws4_request"
	fields := map[string]string{
		"key":              p.Key,
		"x-amz-algorithm":  "AWS4-HMAC-SHA256",
		"x-amz-credential": cred,
		"x-amz-date":       now.Format("20060102T150405Z"),
	}
	conds := []any{
		map[string]string{"bucket": p.Bucket},
		[]any{"eq", "$key", p.Key},
		[]any{"content-length-range", 1, p.MaxBytes},
	}
	if p.KMSKeyARN != "" {
		fields["x-amz-server-side-encryption"] = "aws:kms"
		fields["x-amz-server-side-encryption-aws-kms-key-id"] = p.KMSKeyARN
	}
	if p.RedirectURL != "" {
		fields["success_action_redirect"] = p.RedirectURL
	} else {
		fields["success_action_status"] = "204"
	}
	if cr.SessionToken != "" {
		fields["x-amz-security-token"] = cr.SessionToken
	}
	for _, k := range []string{"x-amz-algorithm", "x-amz-credential", "x-amz-date", "x-amz-server-side-encryption",
		"x-amz-server-side-encryption-aws-kms-key-id", "success_action_redirect", "success_action_status", "x-amz-security-token"} {
		if v, ok := fields[k]; ok {
			conds = append(conds, map[string]string{k: v})
		}
	}
	exp := now.Add(p.Expires)
	pol, err := json.Marshal(map[string]any{"expiration": exp.Format("2006-01-02T15:04:05.000Z"), "conditions": conds})
	if err != nil {
		return PostForm{}, err
	}
	b64 := base64.StdEncoding.EncodeToString(pol)
	fields["policy"] = b64
	fields["x-amz-signature"] = hex.EncodeToString(hmacSHA256(SigningKey(cr.SecretAccessKey, date, c.Region, "s3"), b64))
	u := strings.TrimSuffix(c.s3URL(p.Bucket, ""), "/")
	if c.Endpoint == nil || c.Endpoint("s3") == "" {
		u = "https://" + p.Bucket + ".s3." + c.Region + ".amazonaws.com"
	}
	return PostForm{URL: u + "/", Fields: fields, Expiry: exp}, nil
}
