package awsapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- KMS

// KMSSigner signs SHA-384 digests with a KMS key of spec ECC_NIST_P384.
type KMSSigner struct {
	C     *Client
	KeyID string // key ID, ARN or alias ("alias/denylist-signing")
}

// SignDigest implements denylist.Signer.
func (s KMSSigner) SignDigest(ctx context.Context, digest []byte) ([]byte, error) {
	var out struct{ Signature []byte }
	err := s.C.jsonCall(ctx, "kms", "1.1", "TrentService.Sign", map[string]any{
		"KeyId": s.KeyID, "Message": digest, "MessageType": "DIGEST", "SigningAlgorithm": "ECDSA_SHA_384",
	}, &out)
	if err == nil && len(out.Signature) == 0 {
		err = errors.New("awsapi: KMS returned an empty signature")
	}
	return out.Signature, err
}

// PublicKey fetches the key's public half (DER SubjectPublicKeyInfo).
func (s KMSSigner) PublicKey(ctx context.Context) (*ecdsa.PublicKey, error) {
	var out struct {
		PublicKey []byte
		KeySpec   string
	}
	if err := s.C.jsonCall(ctx, "kms", "1.1", "TrentService.GetPublicKey", map[string]any{"KeyId": s.KeyID}, &out); err != nil {
		return nil, err
	}
	if out.KeySpec != "ECC_NIST_P384" {
		return nil, fmt.Errorf("awsapi: key spec %s, want ECC_NIST_P384", out.KeySpec)
	}
	pub, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, err
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("awsapi: not an ECDSA key")
	}
	return ec, nil
}

// ---------------------------------------------------------------- Secrets Manager

// GetSecretString returns a secret's string value. A secret named by an ARN
// in another region is read there (Stage 5: each stack's subscription reads
// the other stack's replication password).
func (c *Client) GetSecretString(ctx context.Context, id string) (string, error) {
	c = c.In(ARNRegion(id))
	var out struct{ SecretString string }
	err := c.jsonCall(ctx, "secretsmanager", "1.1", "secretsmanager.GetSecretValue", map[string]any{"SecretId": id}, &out)
	return out.SecretString, err
}

// ---------------------------------------------------------------- SQS

// Message is a received SQS message.
type Message struct {
	ID            string `json:"MessageId"`
	ReceiptHandle string
	Body          string
	Attributes    map[string]string
}

// SentAt is the time SQS accepted the message.
func (m Message) SentAt() time.Time {
	ms, err := strconv.ParseInt(m.Attributes["SentTimestamp"], 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.UnixMilli(ms)
}

// SendMessage puts a message on a queue and returns its ID.
func (c *Client) SendMessage(ctx context.Context, queueURL, body string) (string, error) {
	var out struct {
		MessageID string `json:"MessageId"`
	}
	err := c.jsonCall(ctx, "sqs", "1.0", "AmazonSQS.SendMessage", map[string]any{"QueueUrl": queueURL, "MessageBody": body}, &out)
	return out.MessageID, err
}

// ReceiveMessages takes up to max messages, waiting up to wait for the first.
func (c *Client) ReceiveMessages(ctx context.Context, queueURL string, max int, wait, visibility time.Duration) ([]Message, error) {
	var out struct{ Messages []Message }
	err := c.jsonCall(ctx, "sqs", "1.0", "AmazonSQS.ReceiveMessage", map[string]any{
		"QueueUrl": queueURL, "MaxNumberOfMessages": max, "WaitTimeSeconds": int(wait.Seconds()),
		"VisibilityTimeout": int(visibility.Seconds()), "MessageSystemAttributeNames": []string{"SentTimestamp"},
	}, &out)
	return out.Messages, err
}

// DeleteMessage removes a processed message.
func (c *Client) DeleteMessage(ctx context.Context, queueURL, receipt string) error {
	return c.jsonCall(ctx, "sqs", "1.0", "AmazonSQS.DeleteMessage", map[string]any{"QueueUrl": queueURL, "ReceiptHandle": receipt}, nil)
}

// ---------------------------------------------------------------- S3

func (c *Client) s3URL(bucket, key string) string {
	k := escape(strings.TrimPrefix(key, "/"), true)
	if c.Endpoint != nil {
		if e := c.Endpoint("s3"); e != "" {
			return e + "/" + bucket + "/" + k
		}
	}
	return "https://" + bucket + ".s3." + c.Region + ".amazonaws.com/" + k
}

// s3do sends an S3 request. A bucket in another region answers with its
// region (x-amz-bucket-region, on a 301 or a 400), and the request is sent
// once more there: Stage 5's EU stack reads the US stack's reference data and
// deny list, which hold no tenant data.
func (c *Client) s3do(ctx context.Context, method, bucket, key, query string, hdr http.Header, body []byte) (*http.Response, []byte, error) {
	u := c.s3URL(bucket, key)
	if query != "" {
		u = strings.TrimSuffix(u, "/") + "/" + query
	}
	resp, b, err := c.do(ctx, "s3", c.Region, method, u, hdr, body)
	if err != nil && resp != nil && (resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusBadRequest) {
		if r := resp.Header.Get("X-Amz-Bucket-Region"); r != "" && r != c.Region {
			o := c.In(r)
			u := o.s3URL(bucket, key)
			if query != "" {
				u = strings.TrimSuffix(u, "/") + "/" + query
			}
			return o.do(ctx, "s3", o.Region, method, u, hdr, body)
		}
	}
	return resp, b, err
}

// ErrNotFound is returned by GetObject for a missing key.
var ErrNotFound = errors.New("awsapi: object not found")

// GetObject reads an object.
func (c *Client) GetObject(ctx context.Context, bucket, key string) ([]byte, error) {
	_, b, err := c.s3do(ctx, http.MethodGet, bucket, key, "", http.Header{}, nil)
	if IsCode(err, "NoSuchKey") || isStatus(err, http.StatusNotFound) {
		return nil, fmt.Errorf("%w: s3://%s/%s", ErrNotFound, bucket, key)
	}
	return b, err
}

// PutObject writes an object. Bucket default encryption applies.
func (c *Client) PutObject(ctx context.Context, bucket, key, contentType string, body []byte) error {
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	_, _, err := c.s3do(ctx, http.MethodPut, bucket, key, "", h, body)
	return err
}

// ErrExists is returned by PutObjectIfAbsent when the key already exists.
var ErrExists = errors.New("awsapi: object already exists")

// PutObjectIfAbsent writes an object only if no object has the key (S3
// conditional write, If-None-Match: *). It is how two publishers that race for
// the same serial number find out: the second gets ErrExists.
func (c *Client) PutObjectIfAbsent(ctx context.Context, bucket, key, contentType string, body []byte) error {
	return c.PutObjectWith(ctx, bucket, key, contentType, body, PutOptions{IfAbsent: true})
}

// PutOptions are the optional headers of PutObjectWith.
type PutOptions struct {
	IfAbsent bool   // If-None-Match: *; ErrExists if the key exists
	KMSKeyID string // encrypt with SSE-KMS under this key, not the bucket default
}

// PutObjectWith writes an object with options.
func (c *Client) PutObjectWith(ctx context.Context, bucket, key, contentType string, body []byte, o PutOptions) error {
	h := http.Header{}
	if o.IfAbsent {
		h.Set("If-None-Match", "*")
	}
	if o.KMSKeyID != "" {
		h.Set("X-Amz-Server-Side-Encryption", "aws:kms")
		h.Set("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id", o.KMSKeyID)
	}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	_, _, err := c.s3do(ctx, http.MethodPut, bucket, key, "", h, body)
	if o.IfAbsent && (isStatus(err, http.StatusPreconditionFailed) || IsCode(err, "PreconditionFailed")) {
		return fmt.Errorf("%w: s3://%s/%s", ErrExists, bucket, key)
	}
	return err
}

// ListObjects returns every key under prefix (ListObjectsV2, all pages).
func (c *Client) ListObjects(ctx context.Context, bucket, prefix string) ([]string, error) {
	var keys []string
	token := ""
	for page := 0; page < 10000; page++ {
		q := "list-type=2&prefix=" + escape(prefix, false)
		if token != "" {
			q += "&continuation-token=" + escape(token, false)
		}
		_, b, err := c.s3do(ctx, http.MethodGet, bucket, "", "?"+q, http.Header{}, nil)
		if err != nil {
			return nil, err
		}
		var r struct {
			Contents []struct {
				Key string `xml:"Key"`
			} `xml:"Contents"`
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
		}
		if err := xml.Unmarshal(b, &r); err != nil {
			return nil, fmt.Errorf("awsapi: ListObjectsV2: %w", err)
		}
		for _, o := range r.Contents {
			keys = append(keys, o.Key)
		}
		if !r.IsTruncated || r.NextContinuationToken == "" {
			return keys, nil
		}
		token = r.NextContinuationToken
	}
	return nil, errors.New("awsapi: ListObjectsV2: too many pages")
}

// DeleteObject removes an object.
func (c *Client) DeleteObject(ctx context.Context, bucket, key string) error {
	_, _, err := c.s3do(ctx, http.MethodDelete, bucket, key, "", http.Header{}, nil)
	return err
}

func isStatus(err error, status int) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == status
}

// ---------------------------------------------------------------- CloudWatch

// Metric is one CloudWatch data point.
type Metric struct {
	Name       string
	Value      float64
	Unit       string // "Count", "Seconds", "None"
	Dimensions map[string]string
}

// PutMetrics publishes data points to a namespace (query protocol).
func (c *Client) PutMetrics(ctx context.Context, namespace string, ms []Metric) error {
	f := url.Values{"Action": {"PutMetricData"}, "Version": {"2010-08-01"}, "Namespace": {namespace}}
	for i, m := range ms {
		p := fmt.Sprintf("MetricData.member.%d.", i+1)
		f.Set(p+"MetricName", m.Name)
		f.Set(p+"Value", strconv.FormatFloat(m.Value, 'g', -1, 64))
		if m.Unit != "" {
			f.Set(p+"Unit", m.Unit)
		}
		names := make([]string, 0, len(m.Dimensions))
		for k := range m.Dimensions {
			names = append(names, k)
		}
		sort.Strings(names)
		for j, k := range names {
			d := fmt.Sprintf("%sDimensions.member.%d.", p, j+1)
			f.Set(d+"Name", k)
			f.Set(d+"Value", m.Dimensions[k])
		}
	}
	h := http.Header{}
	h.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	_, _, err := c.do(ctx, "monitoring", c.Region, http.MethodPost, c.endpoint("monitoring", c.Region)+"/", h, []byte(f.Encode()))
	return err
}

// ---------------------------------------------------------------- Route 53

// RecordChange is one change to a resource record set.
type RecordChange struct {
	Action string // "UPSERT" or "DELETE"
	Name   string
	Type   string
	TTL    int
	Values []string // TXT values must already carry their quotes
}

const r53ns = "https://route53.amazonaws.com/doc/2013-04-01/"

type r53Change struct {
	Action string `xml:"Action"`
	RRSet  struct {
		Name    string   `xml:"Name"`
		Type    string   `xml:"Type"`
		TTL     int      `xml:"TTL"`
		Records []string `xml:"ResourceRecords>ResourceRecord>Value"`
	} `xml:"ResourceRecordSet"`
}

// ChangeRecords applies changes to a hosted zone and returns the change ID.
func (c *Client) ChangeRecords(ctx context.Context, zoneID, comment string, changes []RecordChange) (string, error) {
	type batch struct {
		XMLName xml.Name    `xml:"ChangeResourceRecordSetsRequest"`
		NS      string      `xml:"xmlns,attr"`
		Comment string      `xml:"ChangeBatch>Comment,omitempty"`
		Changes []r53Change `xml:"ChangeBatch>Changes>Change"`
	}
	b := batch{NS: r53ns, Comment: comment}
	for _, ch := range changes {
		var x r53Change
		x.Action, x.RRSet.Name, x.RRSet.Type, x.RRSet.TTL, x.RRSet.Records = ch.Action, ch.Name, ch.Type, ch.TTL, ch.Values
		b.Changes = append(b.Changes, x)
	}
	body, err := xml.Marshal(b)
	if err != nil {
		return "", err
	}
	body = append([]byte(xml.Header), body...)
	h := http.Header{}
	h.Set("Content-Type", "application/xml")
	zone := strings.TrimPrefix(zoneID, "/hostedzone/")
	_, rb, err := c.do(ctx, "route53", "us-east-1", http.MethodPost, c.endpoint("route53", "us-east-1")+"/2013-04-01/hostedzone/"+zone+"/rrset/", h, body)
	if err != nil {
		return "", err
	}
	var out struct {
		ID string `xml:"ChangeInfo>Id"`
	}
	if err := xml.Unmarshal(rb, &out); err != nil {
		return "", err
	}
	return out.ID, nil
}

// WaitChange polls a Route 53 change until it is INSYNC.
func (c *Client) WaitChange(ctx context.Context, changeID string, every time.Duration) error {
	id := strings.TrimPrefix(changeID, "/change/")
	for {
		_, rb, err := c.do(ctx, "route53", "us-east-1", http.MethodGet, c.endpoint("route53", "us-east-1")+"/2013-04-01/change/"+id, http.Header{}, nil)
		if err != nil {
			return err
		}
		var out struct {
			Status string `xml:"ChangeInfo>Status"`
		}
		if err := xml.Unmarshal(rb, &out); err != nil {
			return err
		}
		if out.Status == "INSYNC" {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(every):
		}
	}
}

// ---------------------------------------------------------------- Stage 1 additions

// Entry is one message of a batch send. GroupID and DedupID are for FIFO
// queues and may be empty for standard queues.
type Entry struct {
	ID      string
	Body    string
	GroupID string
	DedupID string
}

// SendMessageBatch sends up to ten messages and returns the IDs of entries
// that failed, with their reasons.
func (c *Client) SendMessageBatch(ctx context.Context, queueURL string, es []Entry) (map[string]string, error) {
	if len(es) == 0 || len(es) > 10 {
		return nil, fmt.Errorf("sqs: batch of %d messages", len(es))
	}
	entries := make([]map[string]any, len(es))
	for i, e := range es {
		m := map[string]any{"Id": e.ID, "MessageBody": e.Body}
		if e.GroupID != "" {
			m["MessageGroupId"] = e.GroupID
		}
		if e.DedupID != "" {
			m["MessageDeduplicationId"] = e.DedupID
		}
		entries[i] = m
	}
	var out struct {
		Failed []struct {
			ID      string `json:"Id"`
			Code    string
			Message string
		}
	}
	if err := c.jsonCall(ctx, "sqs", "1.0", "AmazonSQS.SendMessageBatch", map[string]any{"QueueUrl": queueURL, "Entries": entries}, &out); err != nil {
		return nil, err
	}
	failed := map[string]string{}
	for _, f := range out.Failed {
		failed[f.ID] = f.Code + ": " + f.Message
	}
	return failed, nil
}

// ChangeMessageVisibility extends (or ends) a received message's invisibility.
func (c *Client) ChangeMessageVisibility(ctx context.Context, queueURL, receipt string, visibility time.Duration) error {
	return c.jsonCall(ctx, "sqs", "1.0", "AmazonSQS.ChangeMessageVisibility", map[string]any{
		"QueueUrl": queueURL, "ReceiptHandle": receipt, "VisibilityTimeout": int(visibility.Seconds())}, nil)
}

// Email is a plain-text message for SES.
type Email struct {
	From, To, Subject, Text string
	ConfigurationSet        string
	// Tags are message tags (name to value), returned in delivery events.
	Tags map[string]string
}

// SendEmail sends a plain-text email through the SES v2 API and returns the
// message ID.
func (c *Client) SendEmail(ctx context.Context, e Email) (string, error) {
	in := map[string]any{
		"FromEmailAddress": e.From,
		"Destination":      map[string]any{"ToAddresses": []string{e.To}},
		"Content": map[string]any{"Simple": map[string]any{
			"Subject": map[string]any{"Data": e.Subject, "Charset": "UTF-8"},
			"Body":    map[string]any{"Text": map[string]any{"Data": e.Text, "Charset": "UTF-8"}},
		}},
	}
	if e.ConfigurationSet != "" {
		in["ConfigurationSetName"] = e.ConfigurationSet
	}
	if len(e.Tags) > 0 {
		var tags []map[string]string
		for k, v := range e.Tags {
			tags = append(tags, map[string]string{"Name": k, "Value": v})
		}
		in["EmailTags"] = tags
	}
	body, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	hdr := http.Header{}
	hdr.Set("Content-Type", "application/json")
	_, b, err := c.do(ctx, "ses", c.Region, http.MethodPost, c.endpoint("email", c.Region)+"/v2/email/outbound-emails", hdr, body)
	if err != nil {
		return "", err
	}
	var out struct {
		MessageID string `json:"MessageId"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return "", err
	}
	return out.MessageID, nil
}

// ---------------------------------------------------------------- KMS ML-DSA and Lambda (Stage 4)

// KMSSign signs msg with a KMS key: for ML-DSA, messageType EXTERNAL_MU (a
// 64-byte mu) or RAW, and algorithm ML_DSA_SHAKE_256. A key named by an ARN
// in another region is called there.
func (c *Client) KMSSign(ctx context.Context, keyID string, msg []byte, messageType, algorithm string) ([]byte, error) {
	c = c.In(ARNRegion(keyID))
	var out struct{ Signature []byte }
	err := c.jsonCall(ctx, "kms", "1.1", "TrentService.Sign", map[string]any{
		"KeyId": keyID, "Message": msg, "MessageType": messageType, "SigningAlgorithm": algorithm,
	}, &out)
	if err == nil && len(out.Signature) == 0 {
		err = errors.New("awsapi: KMS returned an empty signature")
	}
	return out.Signature, err
}

// KMSPublicKey returns a key's public half (DER SubjectPublicKeyInfo) and
// spec. A key named by an ARN in another region is read there (Stage 5: each
// stack publishes both stacks' export keys, and the EU stack verifies the
// US stack's deny list).
func (c *Client) KMSPublicKey(ctx context.Context, keyID string) ([]byte, string, error) {
	c = c.In(ARNRegion(keyID))
	var out struct {
		PublicKey []byte
		KeySpec   string
	}
	err := c.jsonCall(ctx, "kms", "1.1", "TrentService.GetPublicKey", map[string]any{"KeyId": keyID}, &out)
	return out.PublicKey, out.KeySpec, err
}

// Invoke calls a Lambda function synchronously and returns its response. A
// function error (X-Amz-Function-Error) is an error.
func (c *Client) Invoke(ctx context.Context, function string, payload []byte) ([]byte, error) {
	hdr := http.Header{}
	hdr.Set("Content-Type", "application/json")
	hdr.Set("X-Amz-Invocation-Type", "RequestResponse")
	resp, b, err := c.do(ctx, "lambda", c.Region, http.MethodPost,
		c.endpoint("lambda", c.Region)+"/2015-03-31/functions/"+url.PathEscape(function)+"/invocations", hdr, payload)
	if err != nil {
		return nil, err
	}
	if fe := resp.Header.Get("X-Amz-Function-Error"); fe != "" {
		if len(b) > 500 {
			b = b[:500]
		}
		return nil, fmt.Errorf("awsapi: lambda %s: %s: %s", function, fe, b)
	}
	return b, nil
}

// BedrockInvoke calls Amazon Bedrock's InvokeModel with a JSON body (Stage
// 5: the extraction agent in the EU stack, through a geographic inference
// profile that keeps processing within the EU). modelID is the model or
// inference profile ID, such as eu.anthropic.claude-....
func (c *Client) BedrockInvoke(ctx context.Context, modelID string, body []byte) ([]byte, error) {
	u := c.endpoint("bedrock-runtime", c.Region) + "/model/" + url.PathEscape(modelID) + "/invoke"
	hdr := http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}}
	_, b, err := c.do(ctx, "bedrock", c.Region, http.MethodPost, u, hdr, body)
	return b, err
}
