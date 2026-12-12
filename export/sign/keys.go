package sign

import (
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
	if len(labels) != len(keys) || len(keys) == 0 {
		return nil, errors.New("sign: one label per key, and at least one key")
	}
	f := KeysFile{Format: KeysFormat}
	for i, pk := range keys {
		der, err := SPKI(pk)
		if err != nil {
			return nil, err
		}
		st := "retired"
		if i == 0 {
			st = "current"
		}
		f.Keys = append(f.Keys, PublishedKey{KeyID: KeyID(labels[i], pk), Alg: Alg, Context: manifest.Context,
			PublicKey: base64.StdEncoding.EncodeToString(der), Status: st})
	}
	return json.MarshalIndent(f, "", " ")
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
