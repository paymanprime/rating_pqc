package sign

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/paymanprime/rating_pqc/export/manifest"
)

// PublishedKey is one entry of the published keys file, /export-keys.json
// (Stage 4 plan, "Keys and verifiers"). Retired keys stay in the file, so a
// pack signed before a rotation still verifies.
type PublishedKey struct {
	KeyID     string `json:"key_id"`
	Alg       string `json:"alg"`
	Context   string `json:"context"`
	PublicKey string `json:"public_key"` // base64 DER SubjectPublicKeyInfo
	Status    string `json:"status,omitempty"`
}

// KeysFile is the published keys file.
type KeysFile struct {
	Format string         `json:"format"`
	Keys   []PublishedKey `json:"keys"`
}

// KeysFormat names the file's format.
const KeysFormat = "pqr-export-keys/1"

// Publish writes the keys file for raw ML-DSA-65 public keys, by label.
// The first key is the current one.
func Publish(labels []string, keys [][]byte) ([]byte, error) {
	return PublishWith(labels, keys, nil, nil)
}

// PublishWith also publishes each ML-DSA-65 key under the audit checkpoint
// context, and the Ed25519 keys that sign checkpoints beside them (Stage 6).
func PublishWith(labels []string, keys [][]byte, edLabels []string, edKeys []ed25519.PublicKey) ([]byte, error) {
	if len(labels) != len(keys) || len(keys) == 0 || len(edLabels) != len(edKeys) {
		return nil, errors.New("sign: one label per key, and at least one key")
	}
	f := KeysFile{Format: KeysFormat}
	for _, ctx := range []string{manifest.Context, AuditContext} {
		for i, pk := range keys {
			der, err := SPKI(pk)
			if err != nil {
				return nil, err
			}
			st := "retired"
			if i == 0 {
				st = "current"
			}
			f.Keys = append(f.Keys, PublishedKey{KeyID: KeyID(labels[i], pk), Alg: Alg, Context: ctx,
				PublicKey: base64.StdEncoding.EncodeToString(der), Status: st})
		}
	}
	for i, pk := range edKeys {
		der, err := x509.MarshalPKIXPublicKey(pk)
		if err != nil {
			return nil, err
		}
		st := "retired"
		if i == 0 {
			st = "current"
		}
		f.Keys = append(f.Keys, PublishedKey{KeyID: KeyID(edLabels[i], pk), Alg: "Ed25519", Context: AuditContext,
			PublicKey: base64.StdEncoding.EncodeToString(der), Status: st})
	}
	return json.MarshalIndent(f, "", " ")
}

// AuditKey is a published key that signs audit checkpoints.
type AuditKey struct {
	Alg string
	PK  []byte
}

// LoadAuditKeys reads the keys that sign audit checkpoints, by key ID:
// ML-DSA-65 keys published under AuditContext, and Ed25519 keys.
func LoadAuditKeys(b []byte) (map[string]AuditKey, error) {
	var f KeysFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	out := map[string]AuditKey{}
	for _, e := range f.Keys {
		if e.Context != AuditContext || (e.Alg != Alg && e.Alg != "Ed25519") {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(e.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", e.KeyID, err)
		}
		var pk []byte
		if e.Alg == Alg {
			if pk, err = ParseSPKI(der); err != nil {
				return nil, fmt.Errorf("key %s: %w", e.KeyID, err)
			}
		} else {
			pub, err := x509.ParsePKIXPublicKey(der)
			ed, ok := pub.(ed25519.PublicKey)
			if err != nil || !ok {
				return nil, fmt.Errorf("key %s: not an Ed25519 key", e.KeyID)
			}
			pk = ed
		}
		label, _, _ := strings.Cut(e.KeyID, ":")
		if KeyID(label, pk) != e.KeyID {
			return nil, fmt.Errorf("key %s: the identifier does not match the key", e.KeyID)
		}
		out[e.KeyID] = AuditKey{Alg: e.Alg, PK: pk}
	}
	if len(out) == 0 {
		return nil, errors.New("no audit checkpoint key in the keys file")
	}
	return out, nil
}

// AuditVerifier checks checkpoint signatures with published keys: Ed25519
// always, ML-DSA-65 on Go 1.27 and later.
func AuditVerifier(keys map[string]AuditKey) func(alg, keyID string, msg, sig []byte) bool {
	return func(alg, keyID string, msg, sig []byte) bool {
		k, ok := keys[keyID]
		if !ok || k.Alg != alg {
			return false
		}
		if alg == "Ed25519" {
			return len(k.PK) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(k.PK), msg, sig)
		}
		return VerifyContext(k.PK, AuditContext, msg, sig)
	}
}

// LoadKeys reads a published keys file into key ID -> raw public key, for
// Verifier. Each key's identifier must match the key it names.
func LoadKeys(b []byte) (map[string][]byte, error) {
	var f KeysFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, e := range f.Keys {
		if e.Alg != Alg || e.Context != manifest.Context {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(e.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", e.KeyID, err)
		}
		pk, err := ParseSPKI(der)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", e.KeyID, err)
		}
		label, _, _ := strings.Cut(e.KeyID, ":")
		if KeyID(label, pk) != e.KeyID {
			return nil, fmt.Errorf("key %s: the identifier does not match the key", e.KeyID)
		}
		out[e.KeyID] = pk
	}
	if len(out) == 0 {
		return nil, errors.New("no ML-DSA-65 key for the manifest context in the keys file")
	}
	return out, nil
}
