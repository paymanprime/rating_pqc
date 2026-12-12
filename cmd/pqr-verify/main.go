// Command pqr-verify checks a regulator pack offline (Stage 4 plan, "Keys
// and verifiers"): the manifest's ML-DSA-65 signature under the published
// key and the context string, its canonical order, and every file. A
// regulator or auditor can run it without us.
//
//	pqr-verify -keys export-keys.json (-zip pack.zip | -dir DIR)
//
// The keys file is the one published at /export-keys.json. Exit codes: 0 the
// pack verifies, 1 it does not, 2 usage. ML-DSA needs a Go 1.27 build.
package main

import (
	"archive/zip"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/export/pack"
	"github.com/paymanprime/rating_pqc/export/sign"
)

// readZip and readDir return the signed manifest and every other file but
// the README.
func readZip(path string) ([]byte, map[string][]byte, error) {
	z, err := zip.OpenReader(path)
	if err != nil {
		return nil, nil, err
	}
	defer z.Close()
	files := map[string][]byte{}
	var signed []byte
	for _, f := range z.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.UncompressedSize64 > 256<<20 {
			return nil, nil, fmt.Errorf("%s is too large", f.Name)
		}
		r, err := f.Open()
		if err != nil {
			return nil, nil, err
		}
		b, err := io.ReadAll(io.LimitReader(r, 256<<20))
		r.Close()
		if err != nil {
			return nil, nil, err
		}
		if _, dup := files[f.Name]; dup {
			return nil, nil, fmt.Errorf("%s appears twice", f.Name)
		}
		switch f.Name {
		case pack.ManifestName:
			signed = b
		case "README.txt":
		default:
			files[f.Name] = b
		}
	}
	return signed, files, nil
}

func readDir(dir string) ([]byte, map[string][]byte, error) {
	files := map[string][]byte{}
	var signed []byte
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		switch rel {
		case pack.ManifestName:
			signed = b
		case "README.txt":
		default:
			files[rel] = b
		}
		return nil
	})
	return signed, files, err
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqr-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keysPath := fs.String("keys", "", "the published keys file (export-keys.json)")
	zipPath := fs.String("zip", "", "a pack bundle")
	dir := fs.String("dir", "", "a pack unpacked into a directory")
	if err := fs.Parse(args); err != nil || *keysPath == "" || (*zipPath == "") == (*dir == "") {
		fmt.Fprintln(stderr, "usage: pqr-verify -keys export-keys.json (-zip pack.zip | -dir DIR)")
		return 2
	}
	if !sign.Available {
		fmt.Fprintln(stderr, "pqr-verify: this build cannot verify ML-DSA; build it with Go 1.27 or later")
		return 2
	}
	kb, err := os.ReadFile(*keysPath)
	if err != nil {
		fmt.Fprintln(stderr, "pqr-verify:", err)
		return 2
	}
	keys, err := sign.LoadKeys(kb)
	if err != nil {
		fmt.Fprintln(stderr, "pqr-verify:", err)
		return 2
	}
	var signed []byte
	var files map[string][]byte
	if *zipPath != "" {
		signed, files, err = readZip(*zipPath)
	} else {
		signed, files, err = readDir(*dir)
	}
	if err == nil && signed == nil {
		err = errors.New("no " + pack.ManifestName)
	}
	if err != nil {
		fmt.Fprintln(stdout, "FAIL:", err)
		return 1
	}
	m, err := manifest.Verify(signed, files, sign.Alg, sign.Verifier(keys))
	if err != nil {
		fmt.Fprintln(stdout, "FAIL:", err)
		return 1
	}
	fmt.Fprintf(stdout, "OK: %d files; tenant %s; as of %s; method %s; profile %s; signed with %s\n",
		len(m.Files), m.Tenant, m.AsOf.Format("2006-01-02"), m.Method, m.Profile, sign.Alg)
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
