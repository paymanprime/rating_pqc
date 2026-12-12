package awsapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// AWS's published SigV4 example: IAM ListUsers (General Reference, "Signature
// Version 4 signing process" worked example).
func TestSigV4IAMExample(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	c := Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	Sign(req, EmptySHA256, c, "iam", "us-east-1", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("authorization\n got %s\nwant %s", got, want)
	}
}

// AWS's published S3 example: GET /test.txt with a Range header (S3 API
// Reference, "Signature calculations for the Authorization header", example 1).
func TestSigV4S3Example(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	c := Credentials{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
	Sign(req, EmptySHA256, c, "s3", "us-east-1", time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	if !strings.HasSuffix(req.Header.Get("Authorization"), "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41") {
		t.Fatalf("authorization %s", req.Header.Get("Authorization"))
	}
}

type static Credentials

func (s static) Retrieve(context.Context) (Credentials, error) { return Credentials(s), nil }

// fakeAWS answers the JSON and REST calls the platform makes, checking that each
// request is signed.
func fakeAWS(t *testing.T, key *ecdsa.PrivateKey) (*Client, *[]string) {
	var calls []string
	objects := map[string][]byte{}
	queue := []Message{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKID/") || r.Header.Get("X-Amz-Security-Token") != "tok" {
			http.Error(w, `{"__type":"UnrecognizedClientException","message":"unsigned"}`, http.StatusForbidden)
			return
		}
		body, _ := io.ReadAll(r.Body)
		target := r.Header.Get("X-Amz-Target")
		calls = append(calls, r.Method+" "+r.URL.Path+" "+target)
		var in map[string]any
		_ = json.Unmarshal(body, &in)
		switch {
		case target == "TrentService.Sign":
			var req struct{ Message []byte }
			_ = json.Unmarshal(body, &req)
			if in["MessageType"] != "DIGEST" || in["SigningAlgorithm"] != "ECDSA_SHA_384" {
				http.Error(w, `{"__type":"ValidationException"}`, 400)
				return
			}
			sig, _ := ecdsa.SignASN1(rand.Reader, key, req.Message)
			_ = json.NewEncoder(w).Encode(map[string]any{"Signature": sig})
		case target == "TrentService.GetPublicKey":
			der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
			_ = json.NewEncoder(w).Encode(map[string]any{"PublicKey": der, "KeySpec": "ECC_NIST_P384"})
		case target == "AmazonSQS.SendMessage":
			queue = append(queue, Message{ID: "m1", ReceiptHandle: "rh1", Body: in["MessageBody"].(string), Attributes: map[string]string{"SentTimestamp": "1765700000000"}})
			_ = json.NewEncoder(w).Encode(map[string]any{"MessageId": "m1"})
		case target == "AmazonSQS.ReceiveMessage":
			_ = json.NewEncoder(w).Encode(map[string]any{"Messages": queue})
		case target == "AmazonSQS.DeleteMessage":
			queue = nil
			w.Write([]byte("{}"))
		case target == "secretsmanager.GetSecretValue":
			_ = json.NewEncoder(w).Encode(map[string]any{"SecretString": "s3cret"})
		case r.URL.Path == "/" && r.Method == "POST": // CloudWatch query protocol
			if f, _ := url.ParseQuery(string(body)); f.Get("Action") != "PutMetricData" || f.Get("MetricData.member.1.Dimensions.member.1.Value") != "ccadb" {
				http.Error(w, "<ErrorResponse><Error><Code>InvalidAction</Code></Error></ErrorResponse>", 400)
				return
			}
			w.Write([]byte("<PutMetricDataResponse/>"))
		case strings.HasPrefix(r.URL.Path, "/2013-04-01/hostedzone/"):
			w.Write([]byte(`<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C1</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>`))
		case strings.HasPrefix(r.URL.Path, "/2013-04-01/change/"):
			w.Write([]byte(`<GetChangeResponse><ChangeInfo><Id>/change/C1</Id><Status>INSYNC</Status></ChangeInfo></GetChangeResponse>`))
		case r.Method == "PUT":
			if r.Header.Get("X-Amz-Content-Sha256") != HexSHA256(body) {
				http.Error(w, "<Error><Code>XAmzContentSHA256Mismatch</Code></Error>", 400)
				return
			}
			objects[r.URL.Path] = body
		case r.Method == "GET":
			b, ok := objects[r.URL.Path]
			if !ok {
				http.Error(w, "<Error><Code>NoSuchKey</Code><Message>gone</Message></Error>", 404)
				return
			}
			w.Write(b)
		}
	}))
	t.Cleanup(srv.Close)
	c := &Client{Region: "us-east-1", Creds: static{AccessKeyID: "AKID", SecretAccessKey: "secret", SessionToken: "tok"},
		HTTP: srv.Client(), Endpoint: func(string) string { return srv.URL }}
	return c, &calls
}

func TestServicesAgainstFake(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	c, calls := fakeAWS(t, key)
	ctx := context.Background()

	s := KMSSigner{C: c, KeyID: "alias/denylist-signing"}
	d := sha512.Sum384([]byte("list"))
	sig, err := s.SignDigest(ctx, d[:])
	if err != nil {
		t.Fatal(err)
	}
	pub, err := s.PublicKey(ctx)
	if err != nil || !ecdsa.VerifyASN1(pub, d[:], sig) {
		t.Fatalf("kms round trip: %v", err)
	}
	if _, err := c.SendMessage(ctx, "https://sqs/q", `{"a":1}`); err != nil {
		t.Fatal(err)
	}
	ms, err := c.ReceiveMessages(ctx, "https://sqs/q", 10, 0, 30*time.Second)
	if err != nil || len(ms) != 1 || ms[0].Body != `{"a":1}` || ms[0].SentAt().Year() != 2025 {
		t.Fatalf("receive: %v %+v", err, ms)
	}
	if err := c.DeleteMessage(ctx, "https://sqs/q", ms[0].ReceiptHandle); err != nil {
		t.Fatal(err)
	}
	if err := c.PutObject(ctx, "bucket", "a dir/key+1.json", "application/json", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if b, err := c.GetObject(ctx, "bucket", "a dir/key+1.json"); err != nil || string(b) != "{}" {
		t.Fatalf("get: %v", err)
	}
	if _, err := c.GetObject(ctx, "bucket", "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing object: %v", err)
	}
	if v, err := c.GetSecretString(ctx, "certspotter"); err != nil || v != "s3cret" {
		t.Fatalf("secret: %v", err)
	}
	if err := c.PutMetrics(ctx, "PQR/Test", []Metric{{Name: "GoodRun", Value: 1, Unit: "Count", Dimensions: map[string]string{"Source": "ccadb"}}}); err != nil {
		t.Fatal(err)
	}
	id, err := c.ChangeRecords(ctx, "/hostedzone/Z1", "acme", []RecordChange{{Action: "UPSERT", Name: "_acme-challenge.p01.use1.scan.pqr.example.", Type: "TXT", TTL: 60, Values: []string{`"abc"`}}})
	if err != nil || id != "/change/C1" {
		t.Fatalf("route53: %v %q", err, id)
	}
	if err := c.WaitChange(ctx, id, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 12 {
		t.Errorf("calls: %v", *calls)
	}
	// Unsigned requests are refused and surface as APIError.
	c.Creds = static{AccessKeyID: "OTHER", SecretAccessKey: "x"}
	if _, err := c.SendMessage(ctx, "q", "x"); !IsCode(err, "UnrecognizedClientException") {
		t.Fatalf("expected an API error, got %v", err)
	}
}

func TestIMDSProvider(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "PUT" && r.URL.Path == "/latest/api/token":
			w.Write([]byte("TOKEN"))
		case r.Header.Get("X-aws-ec2-metadata-token") != "TOKEN":
			w.WriteHeader(401)
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/":
			w.Write([]byte("probe-host\n"))
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/probe-host":
			w.Write([]byte(`{"Code":"Success","AccessKeyId":"ASIA1","SecretAccessKey":"s","Token":"t","Expiration":"2030-01-01T00:00:00Z"}`))
		}
	}))
	defer srv.Close()
	c, err := IMDSProvider{Endpoint: srv.URL}.Retrieve(context.Background())
	if err != nil || c.AccessKeyID != "ASIA1" || c.SessionToken != "t" || c.Expires.Year() != 2030 {
		t.Fatalf("%v %+v", err, c)
	}
}

// TestListObjects pages through ListObjectsV2, passing the continuation
// token back unchanged even when it holds characters that need escaping.
func TestListObjects(t *testing.T) {
	const token = "1a+b/c=="
	var seen []url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKID/") || r.URL.Path != "/bucket/" {
			http.Error(w, "<Error><Code>AccessDenied</Code></Error>", http.StatusForbidden)
			return
		}
		q := r.URL.Query()
		seen = append(seen, q)
		if q.Get("list-type") != "2" || q.Get("prefix") != "results-shadow/groups/us-east-1/run 1/" {
			http.Error(w, "<Error><Code>InvalidArgument</Code></Error>", http.StatusBadRequest)
			return
		}
		switch q.Get("continuation-token") {
		case "":
			fmt.Fprintf(w, `<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>%s</NextContinuationToken><Contents><Key>a</Key></Contents><Contents><Key>b</Key></Contents></ListBucketResult>`, token)
		case token:
			w.Write([]byte(`<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>c</Key></Contents></ListBucketResult>`))
		default:
			http.Error(w, "<Error><Code>InvalidArgument</Code></Error>", http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	c := &Client{Region: "us-east-1", Creds: static{AccessKeyID: "AKID", SecretAccessKey: "secret"},
		HTTP: srv.Client(), Endpoint: func(string) string { return srv.URL }}
	keys, err := c.ListObjects(context.Background(), "bucket", "results-shadow/groups/us-east-1/run 1/")
	if err != nil || strings.Join(keys, ",") != "a,b,c" || len(seen) != 2 {
		t.Fatalf("ListObjects = %v, %v after %d calls", keys, err, len(seen))
	}
	// Without an endpoint override the request goes to the bucket's virtual host.
	if u := (&Client{Region: "us-west-2"}).s3URL("b", ""); u != "https://b.s3.us-west-2.amazonaws.com/" {
		t.Error(u)
	}
}

// TestPresignPost checks the policy's conditions and recomputes the
// signature from the published algorithm.
func TestPresignPost(t *testing.T) {
	at := time.Date(2027, 1, 15, 10, 0, 0, 0, time.UTC)
	c := &Client{Region: "us-east-1", Creds: static{AccessKeyID: "AKID", SecretAccessKey: "secret", SessionToken: "tok"},
		Now: func() time.Time { return at }}
	f, err := c.PresignPost(context.Background(), PostPolicy{Bucket: "quarantine", Key: "uploads/s1/a1", MaxBytes: 25 << 20,
		KMSKeyARN: "arn:aws:kms:us-east-1:1:key/k", Expires: 5 * time.Minute, RedirectURL: "https://pqr.example/portal/uploads/a1/done"})
	if err != nil {
		t.Fatal(err)
	}
	if f.URL != "https://quarantine.s3.us-east-1.amazonaws.com/" || !f.Expiry.Equal(at.Add(5*time.Minute)) {
		t.Fatalf("form %s %v", f.URL, f.Expiry)
	}
	raw, _ := base64.StdEncoding.DecodeString(f.Fields["policy"])
	var pol struct {
		Expiration string `json:"expiration"`
		Conditions []any  `json:"conditions"`
	}
	if err := json.Unmarshal(raw, &pol); err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{`["eq","$key","uploads/s1/a1"]`, `["content-length-range",1,26214400]`, `{"bucket":"quarantine"}`,
		`{"x-amz-server-side-encryption":"aws:kms"}`, `{"x-amz-security-token":"tok"}`, `"expiration":"2027-01-15T10:05:00.000Z"`,
		`{"success_action_redirect":"https://pqr.example/portal/uploads/a1/done"}`} {
		if !strings.Contains(s, want) {
			t.Errorf("policy lacks %s: %s", want, s)
		}
	}
	k := hmac.New(sha256.New, []byte("AWS4secret"))
	k.Write([]byte("20270115"))
	for _, p := range []string{"us-east-1", "s3", "aws4_request"} {
		k2 := hmac.New(sha256.New, k.Sum(nil))
		k2.Write([]byte(p))
		k = k2
	}
	sig := hmac.New(sha256.New, k.Sum(nil))
	sig.Write([]byte(f.Fields["policy"]))
	if hex.EncodeToString(sig.Sum(nil)) != f.Fields["x-amz-signature"] || f.Fields["x-amz-credential"] != "AKID/20270115/us-east-1/s3/aws4_request" {
		t.Fatalf("signature %s", f.Fields["x-amz-signature"])
	}
	if _, err := c.PresignPost(context.Background(), PostPolicy{Bucket: "b"}); err == nil {
		t.Fatal("an unbounded policy was signed")
	}
}

// TestOtherRegions: a bucket in another region answers with its region and
// the request is repeated there, signed for that region; a KMS key named by
// an ARN is called in its own region.
func TestOtherRegions(t *testing.T) {
	var scopes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := r.Header.Get("Authorization")
		i := strings.Index(a, "Credential=")
		scope := strings.Split(a[i:], "/")[2] // Credential=AKID/date/REGION/service/aws4_request
		scopes = append(scopes, scope)
		if strings.HasPrefix(r.URL.Path, "/us-bucket/") && scope != "us-east-1" {
			w.Header().Set("X-Amz-Bucket-Region", "us-east-1")
			w.WriteHeader(http.StatusMovedPermanently)
			_, _ = io.WriteString(w, `<Error><Code>PermanentRedirect</Code><Message>wrong endpoint</Message></Error>`)
			return
		}
		if r.Header.Get("X-Amz-Target") == "TrentService.GetPublicKey" {
			_, _ = io.WriteString(w, `{"PublicKey":"AQID","KeySpec":"ML_DSA_65"}`)
			return
		}
		_, _ = io.WriteString(w, "contents")
	}))
	defer srv.Close()
	c := &Client{Region: "eu-central-1", Creds: static{AccessKeyID: "AKID", SecretAccessKey: "secret"},
		HTTP: srv.Client(), Endpoint: func(string) string { return srv.URL }}
	ctx := context.Background()
	b, err := c.GetObject(ctx, "us-bucket", "refdata/x.json")
	if err != nil || string(b) != "contents" || strings.Join(scopes, ",") != "eu-central-1,us-east-1" {
		t.Fatalf("redirected read: %q %v %v", b, err, scopes)
	}
	scopes = nil
	if _, err := c.GetObject(ctx, "eu-bucket", "k"); err != nil || strings.Join(scopes, ",") != "eu-central-1" {
		t.Fatalf("own region: %v %v", err, scopes)
	}
	scopes = nil
	if _, _, err := c.KMSPublicKey(ctx, "arn:aws:kms:us-east-1:222222222222:key/abc"); err != nil || strings.Join(scopes, ",") != "us-east-1" {
		t.Fatalf("key by ARN: %v %v", err, scopes)
	}
	scopes = nil
	if _, _, err := c.KMSPublicKey(ctx, "alias/pqr-export-eu-2027"); err != nil || strings.Join(scopes, ",") != "eu-central-1" {
		t.Fatalf("key by alias: %v %v", err, scopes)
	}
	if c.Region != "eu-central-1" || c.In("") != c || c.In("eu-central-1") != c {
		t.Error("In changed the client")
	}
	for arn, want := range map[string]string{"arn:aws:kms:eu-central-1:1:key/x": "eu-central-1", "arn:aws:iam::1:role/x": "", "alias/x": "", "1234": ""} {
		if got := ARNRegion(arn); got != want {
			t.Errorf("ARNRegion(%s) = %q", arn, got)
		}
	}
}
