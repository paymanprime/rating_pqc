// Command packsigner is the signing service for regulator packs (Stage 4
// plan, "Keys and verifiers"): a Lambda function, on a custom runtime, whose
// only permission is kms:Sign and kms:GetPublicKey on the ML-DSA-65 export
// key. It signs nothing but a canonical pqr-export-manifest/1 manifest,
// under the manifest context string.
//
//	PQR_EXPORT_KEY      the KMS key (ARN or alias)
//	PQR_EXPORT_KEY_LABEL the published key's label, e.g. pqr-export-2027
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/paymanprime/rating_pqc/export"
	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/export/sign"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
)

// MaxManifest bounds what the service reads.
const MaxManifest = 4 << 20

type signer interface {
	SignManifest(ctx context.Context, msg []byte) (manifest.Signature, error)
}

// handle signs one request, refusing anything that is not a canonical
// manifest in our format.
func handle(ctx context.Context, k signer, body []byte) ([]byte, error) {
	var req export.SignRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, errors.New("not a signing request")
	}
	msg, err := base64.StdEncoding.DecodeString(req.Manifest)
	if err != nil || len(msg) == 0 || len(msg) > MaxManifest {
		return nil, errors.New("the manifest is missing or too large")
	}
	var m manifest.Manifest
	d := json.NewDecoder(bytes.NewReader(msg))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil || m.Format != manifest.Format {
		return nil, errors.New("not a " + manifest.Format + " manifest")
	}
	c, err := manifest.Canonical(m)
	if err != nil || !bytes.Equal(c, msg) {
		return nil, errors.New("the manifest is not in canonical form")
	}
	s, err := k.SignManifest(ctx, msg)
	if err != nil {
		return nil, err
	}
	return json.Marshal(export.SignResponse{Alg: s.Alg, KeyID: s.KeyID, Sig: base64.StdEncoding.EncodeToString(s.Sig)})
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	api := os.Getenv("AWS_LAMBDA_RUNTIME_API")
	key, label := os.Getenv("PQR_EXPORT_KEY"), os.Getenv("PQR_EXPORT_KEY_LABEL")
	if api == "" || key == "" || label == "" {
		log.Error("set AWS_LAMBDA_RUNTIME_API (the Lambda runtime does), PQR_EXPORT_KEY and PQR_EXPORT_KEY_LABEL")
		os.Exit(2)
	}
	k := &sign.KMS{C: awsapi.NewClient(os.Getenv("AWS_REGION")), Key: key, Label: label}
	if err := serve(context.Background(), &http.Client{Timeout: 0}, "http://"+api, k, log); err != nil {
		log.Error("runtime", "err", err)
		os.Exit(1)
	}
}

// serve runs the Lambda runtime API loop: take the next invocation, answer
// it, repeat.
func serve(ctx context.Context, hc *http.Client, base string, k signer, log *slog.Logger) error {
	for {
		resp, err := hc.Get(base + "/2018-06-01/runtime/invocation/next")
		if err != nil {
			return err
		}
		id := resp.Header.Get("Lambda-Runtime-Aws-Request-Id")
		body, err := io.ReadAll(io.LimitReader(resp.Body, 2*MaxManifest))
		resp.Body.Close()
		if err != nil || id == "" {
			return fmt.Errorf("next invocation: %v", err)
		}
		ictx, cancel := context.WithTimeout(ctx, 25*time.Second)
		out, herr := handle(ictx, k, body)
		cancel()
		path, payload := "/response", out
		if herr != nil {
			log.Warn("refused", "request", id, "err", herr)
			path = "/error"
			payload, _ = json.Marshal(map[string]string{"errorMessage": herr.Error(), "errorType": "SigningRefused"})
		} else {
			log.Info("signed", "request", id)
		}
		r, err := hc.Post(base+"/2018-06-01/runtime/invocation/"+id+path, "application/json", bytes.NewReader(payload))
		if err != nil {
			return err
		}
		r.Body.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}
