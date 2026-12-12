package appenv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/export"
	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/export/sign"
	"github.com/paymanprime/rating_pqc/region"
	"github.com/paymanprime/rating_pqc/web/api"
	"github.com/paymanprime/rating_pqc/web/app"
)

// ExportKey names one published signing key.
type ExportKey struct {
	Label string `json:"label"` // e.g. pqr-export-2027
	Key   string `json:"key"`   // KMS key ARN or alias
}

// ExportKeys reads PQR_EXPORT_KEYS: a JSON list of the export keys, the
// current one first and retired ones after it, so packs signed before a
// rotation still verify.
//
//	PQR_EXPORT_KEYS  [{"label": "pqr-export-2027", "key": "arn:aws:kms:...:key/..."}]
func ExportKeys() ([]ExportKey, error) {
	v := Get("PQR_EXPORT_KEYS")
	if v == "" {
		return nil, nil
	}
	var ks []ExportKey
	if err := json.Unmarshal([]byte(v), &ks); err != nil {
		return nil, fmt.Errorf("PQR_EXPORT_KEYS: %w", err)
	}
	for _, k := range ks {
		if k.Label == "" || k.Key == "" || strings.Contains(k.Label, ":") {
			return nil, errors.New("PQR_EXPORT_KEYS: each key needs a label (without ':') and a key")
		}
	}
	return ks, nil
}

// exportsBucket is where packs are kept.
//
//	PQR_EXPORTS_BUCKET  regulator packs, kept 400 days
func (a *App) exportsBucket() *Bucket {
	if b := Get("PQR_EXPORTS_BUCKET"); b != "" {
		return &Bucket{a.AWS, b}
	}
	return nil
}

// Exports is the regulator-pack side of the web service: packs are read
// from the exports bucket, and /export-keys.json is built from the keys'
// public halves, fetched from KMS once (the web task may call
// kms:GetPublicKey and nothing else on them).
func (a *App) Exports() (*app.Exports, error) {
	ks, err := ExportKeys()
	if err != nil {
		return nil, err
	}
	e := &app.Exports{}
	if b := a.exportsBucket(); b != nil {
		e.Get = b.Get
	}
	if len(ks) > 0 {
		var mu sync.Mutex
		var file []byte
		e.Keys = func(ctx context.Context) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if file != nil {
				return file, nil
			}
			var labels []string
			var pks [][]byte
			for _, k := range ks {
				// Stage 5: each stack publishes both stacks' keys; the
				// client reads a key in another region from there.
				pk, err := (&sign.KMS{C: a.AWS, Key: k.Key, Label: k.Label}).PublicKey(ctx)
				if err != nil {
					return nil, fmt.Errorf("export key %s: %w", k.Label, err)
				}
				labels, pks = append(labels, k.Label), append(pks, pk)
			}
			b, err := sign.Publish(labels, pks)
			if err == nil {
				file = b
			}
			return b, err
		}
	}
	return e, nil
}

// ExportJobs is the worker's side: it builds packs, has the signing service
// sign each manifest, and keeps the bundle in the exports bucket.
//
//	PQR_EXPORT_SIGNER_FUNCTION  the signing service (a Lambda function); unset fails each pack with a reason
func (a *App) ExportJobs() *export.Jobs {
	j := &export.Jobs{DB: a.Deps.DB, Bank: evidence.Default(), PDF: a.Deps.PDF, Log: a.Log}
	if b := a.exportsBucket(); b != nil {
		j.Put = b.Put
	}
	if f := Get("PQR_EXPORT_SIGNER_FUNCTION"); f != "" {
		j.Signers = []manifest.ContextSigner{export.LambdaSigner{C: a.AWS, Function: f}}
	}
	return j
}

// API is the REST API (Stage 4): the same operations as the application,
// with packs read from the exports bucket.
func (a *App) API() (*api.Server, error) {
	rc, err := Region()
	if err != nil {
		return nil, err
	}
	s := &api.Server{DB: a.Deps.DB, Bank: evidence.Default(), Log: a.Log, Region: rc}
	if b := a.exportsBucket(); b != nil {
		s.Packs = b.Get
	}
	return s, nil
}

// Region is this stack's region and the other regions' base URLs (Stage 5:
// PQR_REGION, PQR_REGION_URLS).
func Region() (region.Config, error) { return region.Parse(Get("PQR_REGION"), Get("PQR_REGION_URLS")) }
