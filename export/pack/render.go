package pack

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/report"
)

// ManifestName is the signed manifest's name in a bundle.
const ManifestName = "manifest.signed.json"

// Readme is the bundle's instructions.
const Readme = `Regulator pack

Every file in this pack is listed, with its SHA-256 and size, in
manifest.signed.json, whose exact bytes are signed with ML-DSA-65 (FIPS 204)
under the context string "pqr.example export manifest v1". The public key is
published at https://pqr.example/export-keys.json and in the method paper.

To verify, with either of our verifiers:

  pqr-verify -keys export-keys.json -dir .
  python3 verify_pack.py --keys export-keys.json .

Verification fails if the signature is missing or does not verify, if the
manifest is not in canonical order, if a listed file is missing or changed,
or if a file is present that the manifest does not list (this README and the
manifest itself excepted).
`

// Files renders every part as JSON, CSV and PDF, and the mappings as JSON.
func Files(ctx context.Context, p *Pack, pdf report.PDFRenderer) (map[string][]byte, error) {
	out := map[string][]byte{}
	full, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	for _, part := range Parts {
		j, err := p.JSON(part)
		if err != nil {
			return nil, err
		}
		c, err := p.CSV(part)
		if err != nil {
			return nil, err
		}
		out[Name(part, "json")], out[Name(part, "csv")] = j, c
		b, err := pdf.RenderTemplate(ctx, Template(), "pack.json", full, map[string]string{"part": part})
		if err != nil {
			return nil, fmt.Errorf("pack: %s.pdf: %w", part, err)
		}
		out[Name(part, "pdf")] = b
	}
	for _, m := range p.Mappings {
		b, err := json.MarshalIndent(m, "", " ")
		if err != nil {
			return nil, err
		}
		out["mappings/"+m.ID+".json"] = b
	}
	return out, nil
}

// Bundle zips the files, the signed manifest and the README, in a fixed
// order and with a fixed time, so the same pack zips to the same bytes.
func Bundle(files map[string][]byte, signed []byte) ([]byte, error) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	names := make([]string, 0, len(files))
	for n := range files {
		if !manifest.SafePath(n) || n == ManifestName || n == "README.txt" {
			return nil, fmt.Errorf("pack: cannot bundle %q", n)
		}
		names = append(names, n)
	}
	sort.Strings(names)
	add := func(name string, body []byte) error {
		w, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)})
		if err != nil {
			return err
		}
		_, err = w.Write(body)
		return err
	}
	if err := add("README.txt", []byte(Readme)); err != nil {
		return nil, err
	}
	if err := add(ManifestName, signed); err != nil {
		return nil, err
	}
	for _, n := range names {
		if err := add(n, files[n]); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
