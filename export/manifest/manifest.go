// Package manifest signs regulator-pack exports. The manifest lists every file
// with its SHA-256 and the three identifiers behind the ratings in it; the
// signatures cover the manifest's canonical bytes. Production signs with
// ML-DSA-65 through crypto/mldsa (Go 1.27) under the context string below, and
// may add an Ed25519 signature for receivers whose tools lack ML-DSA.
package manifest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

const Format = "pqr-export-manifest/1"

// Context is the ML-DSA context string (FIPS 204), so a signature made for an
// export can never be passed off as one made for anything else.
const Context = "pqr.example export manifest v1"

type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

type Manifest struct {
	Format      string    `json:"format"`
	Tenant      string    `json:"tenant"`
	AsOf        time.Time `json:"as_of"`
	Generated   time.Time `json:"generated"`
	Method      string    `json:"method"`
	Profile     string    `json:"profile"`
	ProfileHash string    `json:"profile_hash"`
	Files       []File    `json:"files"`
}

type Signature struct {
	Alg   string `json:"alg"` // ML-DSA-65, Ed25519
	KeyID string `json:"key_id"`
	Sig   []byte `json:"sig"`
}

// Signed carries the exact signed bytes base64-encoded: embedded as raw JSON,
// an encoder would re-indent or re-escape them and break every signature.
type Signed struct {
	Manifest   []byte      `json:"manifest"`
	Signatures []Signature `json:"signatures"`
}

// Signer is implemented by the ML-DSA-65 key in the signing service, and by test keys.
type Signer interface {
	Alg() string
	KeyID() string
	Sign(msg []byte) ([]byte, error)
}

// Verifier checks one signature; the published public keys provide them.
type Verifier func(alg, keyID string, msg, sig []byte) bool

// Canonical is the manifest's signed form: files sorted by path, encoded by encoding/json.
func Canonical(m Manifest) ([]byte, error) {
	m.Format = Format
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	for i := 1; i < len(m.Files); i++ {
		if m.Files[i].Path == m.Files[i-1].Path {
			return nil, fmt.Errorf("duplicate path %s", m.Files[i].Path)
		}
	}
	return json.Marshal(m)
}

// Sign builds the manifest for files and signs it with every signer.
func Sign(m Manifest, files map[string][]byte, signers ...Signer) ([]byte, error) {
	m.Files = nil
	for p, b := range files {
		h := sha256.Sum256(b)
		m.Files = append(m.Files, File{Path: p, SHA256: hex.EncodeToString(h[:]), Bytes: len(b)})
	}
	c, err := Canonical(m)
	if err != nil {
		return nil, err
	}
	s := Signed{Manifest: c}
	for _, sg := range signers {
		sig, err := sg.Sign(c)
		if err != nil {
			return nil, err
		}
		s.Signatures = append(s.Signatures, Signature{Alg: sg.Alg(), KeyID: sg.KeyID(), Sig: sig})
	}
	return json.MarshalIndent(s, "", " ")
}

// Verify checks that a required algorithm signed the manifest, that the
// manifest is in canonical form, and that every file is present and unchanged
// and no file is extra.
func Verify(signed []byte, files map[string][]byte, required string, v Verifier) (*Manifest, error) {
	var s Signed
	if err := json.Unmarshal(signed, &s); err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(s.Manifest, &m); err != nil {
		return nil, err
	}
	c, err := Canonical(m)
	if err != nil || string(c) != string(s.Manifest) {
		return nil, errors.New("manifest is not in canonical form")
	}
	ok := false
	for _, sg := range s.Signatures {
		if sg.Alg == required && v(sg.Alg, sg.KeyID, s.Manifest, sg.Sig) {
			ok = true
		}
	}
	if !ok {
		return nil, fmt.Errorf("no valid %s signature", required)
	}
	listed := map[string]bool{}
	for _, f := range m.Files {
		listed[f.Path] = true
		b, present := files[f.Path]
		h := sha256.Sum256(b)
		if !present || hex.EncodeToString(h[:]) != f.SHA256 || len(b) != f.Bytes {
			return nil, fmt.Errorf("file %s missing or changed", f.Path)
		}
	}
	for p := range files {
		if !listed[p] {
			return nil, fmt.Errorf("file %s is not in the manifest", p)
		}
	}
	return &m, nil
}
