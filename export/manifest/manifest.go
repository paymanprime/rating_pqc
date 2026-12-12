// Package manifest signs regulator-pack exports. The manifest lists every file
// with its SHA-256 and the three identifiers behind the ratings in it; the
// signatures cover the manifest's canonical bytes. Production signs with
// ML-DSA-65 through crypto/mldsa (Go 1.27) under the context string below, and
// may add an Ed25519 signature for receivers whose tools lack ML-DSA.
package manifest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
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

// pathRE is a safe relative path: segments of letters, digits, ".", "_"
// and "-", joined by "/", none of them "." or "..". A receiver may unpack
// the files by these names, so no name may escape the directory or mean
// two things.
var pathRE = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$`)

// SafePath reports whether a manifest path is safe to unpack.
func SafePath(p string) bool {
	if len(p) == 0 || len(p) > 200 || !pathRE.MatchString(p) {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." || strings.HasSuffix(seg, ".") {
			return false
		}
	}
	return true
}

// Canonical is the manifest's signed form: files sorted by path, encoded by encoding/json.
func Canonical(m Manifest) ([]byte, error) {
	m.Format = Format
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	for i, f := range m.Files {
		if !SafePath(f.Path) {
			return nil, fmt.Errorf("unsafe path %q", f.Path)
		}
		if i > 0 && f.Path == m.Files[i-1].Path {
			return nil, fmt.Errorf("duplicate path %s", f.Path)
		}
	}
	return json.Marshal(m)
}

// ContextSigner signs with a context, such as the KMS key (export/sign).
type ContextSigner interface {
	SignManifest(ctx context.Context, msg []byte) (Signature, error)
}

// SignWith builds the manifest for files and signs it with every signer.
func SignWith(ctx context.Context, m Manifest, files map[string][]byte, signers ...ContextSigner) ([]byte, error) {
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
		sig, err := sg.SignManifest(ctx, c)
		if err != nil {
			return nil, err
		}
		s.Signatures = append(s.Signatures, sig)
	}
	return json.MarshalIndent(s, "", " ")
}

// TamperCase is one way to tamper with a signed pack (W-09).
type TamperCase struct {
	Name   string
	Signed []byte
	Files  map[string][]byte
}

// TamperCases are the plan's six: a changed byte, an added file, a removed
// file, an altered manifest, a manifest out of canonical order, and a
// manifest signed only by another algorithm (with ed, an Ed25519 key).
func TamperCases(signed []byte, files map[string][]byte, ed ed25519.PrivateKey) []TamperCase {
	cp := func() map[string][]byte {
		out := map[string][]byte{}
		for k, v := range files {
			out[k] = append([]byte(nil), v...)
		}
		return out
	}
	var paths []string
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var s Signed
	_ = json.Unmarshal(signed, &s)
	var m Manifest
	_ = json.Unmarshal(s.Manifest, &m)
	resign := func(raw []byte, sigs []Signature) []byte {
		b, _ := json.MarshalIndent(Signed{Manifest: raw, Signatures: sigs}, "", " ")
		return b
	}
	var out []TamperCase
	f := cp()
	if len(paths) > 0 && len(f[paths[0]]) > 0 {
		f[paths[0]][0] ^= 1
	}
	out = append(out, TamperCase{"a changed byte in a file", signed, f})
	f = cp()
	f["extra.txt"] = []byte("added")
	out = append(out, TamperCase{"an added file", signed, f})
	f = cp()
	if len(paths) > 0 {
		delete(f, paths[len(paths)-1])
	}
	out = append(out, TamperCase{"a removed file", signed, f})
	alt := bytes.Replace(s.Manifest, []byte(`"tenant":"`), []byte(`"tenant":"x`), 1)
	out = append(out, TamperCase{"an altered manifest", resign(alt, s.Signatures), cp()})
	rev := m
	rev.Files = append([]File(nil), m.Files...)
	for i, j := 0, len(rev.Files)-1; i < j; i, j = i+1, j-1 {
		rev.Files[i], rev.Files[j] = rev.Files[j], rev.Files[i]
	}
	rev.Format = Format
	unordered, _ := json.Marshal(rev)
	out = append(out, TamperCase{"a manifest in the wrong order", resign(unordered, s.Signatures), cp()})
	only := []Signature{{Alg: "Ed25519", KeyID: "test", Sig: ed25519.Sign(ed, s.Manifest)}}
	out = append(out, TamperCase{"a missing required algorithm", resign(s.Manifest, only), cp()})
	return out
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
	if s.Manifest == nil {
		return nil, errors.New("no manifest")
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
