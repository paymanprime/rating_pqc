package sign

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
)

func testPK() []byte {
	var b bytes.Buffer
	for i := 0; i < 7; i++ {
		for j := 0; j < 256; j++ {
			b.WriteByte(byte(j))
		}
	}
	for j := 0; j < 160; j++ {
		b.WriteByte(byte(j))
	}
	return b.Bytes()
}

// TestExternalMu: the same bytes as Python's hashlib.shake_256 gives for
// FIPS 204's formula (an independent implementation of SHAKE256).
func TestExternalMu(t *testing.T) {
	mu, err := ExternalMu(testPK(), manifest.Context, []byte(`{"format":"pqr-export-manifest/1"}`))
	if err != nil {
		t.Fatal(err)
	}
	const want = "9536183889cf03e5b8ba81910686a0d9f0340f82a72743249fa06900fc967759e6abdef845092d2b9de1a6061e505cc2603476e1954d96f329fb98bd7bd6c5b0"
	if hex.EncodeToString(mu) != want {
		t.Errorf("mu = %x", mu)
	}
	if _, err := ExternalMu(nil, string(make([]byte, 256)), nil); err == nil {
		t.Error("a 256-byte context was accepted")
	}
}

func TestSPKI(t *testing.T) {
	pk := testPK()
	der, err := SPKI(pk)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseSPKI(der)
	if err != nil || !bytes.Equal(got, pk) {
		t.Fatalf("%v", err)
	}
	if _, err := ParseSPKI(der[:len(der)-1]); err == nil {
		t.Error("a truncated key was accepted")
	}
	bad := bytes.Replace(der, []byte{0x03, 0x04, 0x03, 0x12}, []byte{0x03, 0x04, 0x03, 0x11}, 1) // ML-DSA-44's OID
	if _, err := ParseSPKI(bad); err == nil {
		t.Error("another algorithm's key was accepted")
	}
	other := append([]byte(nil), pk...)
	other[0] ^= 1
	if id := KeyID("pqr-export-2027", pk); !strings.HasPrefix(id, "pqr-export-2027:") || len(KeyID("x", pk)) != 18 || id == KeyID("pqr-export-2027", other) {
		t.Errorf("key id %s", id)
	}
}

// fakeKMS answers GetPublicKey and Sign; sign makes the signature from mu.
func fakeKMS(t *testing.T, pk []byte, sign func(mu []byte) []byte) *awsapi.Client {
	der, _ := SPKI(pk)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var in struct {
			KeyId, MessageType, SigningAlgorithm string
			Message                              []byte
		}
		json.Unmarshal(b, &in) //nolint:errcheck
		switch r.Header.Get("X-Amz-Target") {
		case "TrentService.GetPublicKey":
			json.NewEncoder(w).Encode(map[string]any{"PublicKey": der, "KeySpec": "ML_DSA_65"}) //nolint:errcheck
		case "TrentService.Sign":
			if in.MessageType != "EXTERNAL_MU" || in.SigningAlgorithm != "ML_DSA_SHAKE_256" || len(in.Message) != 64 {
				http.Error(w, `{"__type":"ValidationException"}`, 400)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"Signature": sign(in.Message)}) //nolint:errcheck
		}
	}))
	t.Cleanup(srv.Close)
	return &awsapi.Client{Region: "us-east-1", Creds: creds{}, HTTP: srv.Client(), Endpoint: func(string) string { return srv.URL }}
}

type creds struct{}

func (creds) Retrieve(context.Context) (awsapi.Credentials, error) {
	return awsapi.Credentials{AccessKeyID: "AKID", SecretAccessKey: "secret"}, nil
}

// Without crypto/mldsa the signer still sends mu and checks the size; the
// signature itself is checked on Go 1.27 (sign_go127_test.go).
func TestKMSSignerSendsMu(t *testing.T) {
	if Available {
		t.Skip("covered with real keys in sign_go127_test.go")
	}
	pk := testPK()
	var got []byte
	k := &KMS{C: fakeKMS(t, pk, func(mu []byte) []byte { got = mu; return make([]byte, 3309) }), Key: "alias/export-signing", Label: "pqr-export-2027"}
	msg := []byte(`{"format":"pqr-export-manifest/1"}`)
	s, err := k.SignManifest(context.Background(), msg)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ExternalMu(pk, manifest.Context, msg)
	if !bytes.Equal(got, want) || s.Alg != Alg || s.KeyID != KeyID("pqr-export-2027", pk) {
		t.Errorf("%x %+v", got, s)
	}
}

type vector struct {
	Seed      string `json:"seed"`
	PublicKey string `json:"public_key"`
	Context   string `json:"context"`
	Message   string `json:"message"`
	Mu        string `json:"mu"`
	Signature string `json:"signature"`
}

func loadVector(t *testing.T) (v vector, pk, mu, sig []byte) {
	t.Helper()
	b, err := os.ReadFile("testdata/mldsa65-external-mu.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	pk, _ = hex.DecodeString(v.PublicKey)
	mu, _ = hex.DecodeString(v.Mu)
	sig, _ = hex.DecodeString(v.Signature)
	return
}

// TestMuAgainstOpenSSL: our mu equals OpenSSL's (through Python's
// cryptography MLDSAMuHasher) for the same key, context and message; that
// vector's signature over mu verifies as a signature over the message under
// the context, there and on Go 1.27 (sign_go127_test.go).
func TestMuAgainstOpenSSL(t *testing.T) {
	v, pk, want, _ := loadVector(t)
	if v.Context != manifest.Context {
		t.Fatalf("vector context %q", v.Context)
	}
	mu, err := ExternalMu(pk, v.Context, []byte(v.Message))
	if err != nil || !bytes.Equal(mu, want) {
		t.Errorf("mu %x\nwant %x", mu, want)
	}
}
