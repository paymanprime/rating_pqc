// Command pqr-onprem is the on-premises verifier's bundle (Stage 6 plan,
// "The on-premises verifier"). An operator runs it inside a network we
// cannot reach, on a batch of challenges we issued and signed:
//
//	pqr-onprem verify -batch batch.json -sig batch.sig -keys export-keys.json
//	pqr-onprem run    -batch batch.json -sig batch.sig -keys export-keys.json -out run.jsonl
//
// It refuses a batch whose signature does not verify against our published
// export keys, or whose run window has closed. It connects only to the
// addresses the batch lists, and for each challenge makes one signed TLS
// 1.3 handshake (the Stage 4 evidence handshake: the challenge is the
// ClientHello random, and it stops before any application data). It writes
// a hash-chained run log, one entry per challenge, whose first entry covers
// the batch. The operator reads the log, then uploads it through the
// portal before the deadline.
//
// The image is signed with our Cosign key; verify it without network
// access: cosign verify --key pqr.pub --offline --local-image DIR.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/export/sign"
	"github.com/paymanprime/rating_pqc/offline"
	"github.com/paymanprime/rating_pqc/probe/e4tls"
)

// Version is set at build time.
var Version = "dev"

const usage = `usage:
  pqr-onprem verify -batch FILE -sig FILE -keys export-keys.json
  pqr-onprem run -batch FILE -sig FILE -keys export-keys.json -out FILE [-timeout 10s]
  pqr-onprem version`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil, time.Now)) }

// run is the command; verifier and now are the tests' (nil: the published
// keys' ML-DSA-65 verifier).
func run(args []string, stdout, stderr io.Writer, verifier manifest.Verifier, now func() time.Time) int {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(stdout, "pqr-onprem", Version)
		return 0
	}
	if len(args) == 0 || (args[0] != "verify" && args[0] != "run") {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet("pqr-onprem "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	batchPath := fs.String("batch", "", "the batch, as downloaded")
	sigPath := fs.String("sig", "", "its signature, as downloaded")
	keysPath := fs.String("keys", "", "our published keys (export-keys.json)")
	out := fs.String("out", "", "where to write the run log")
	timeout := fs.Duration("timeout", 10*time.Second, "each handshake's time limit")
	alg := fs.String("alg", sign.Alg, "the signature algorithm required")
	if err := fs.Parse(args[1:]); err != nil || *batchPath == "" || *sigPath == "" || (*keysPath == "" && verifier == nil) || (args[0] == "run" && *out == "") {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	b, bj, err := open(*batchPath, *sigPath, *keysPath, *alg, verifier)
	if err != nil {
		fmt.Fprintln(stderr, "pqr-onprem: refusing the batch:", err)
		return 1
	}
	t := now()
	fmt.Fprintf(stdout, "batch %s for supplier %s, run by the %s; %d endpoints; run by %s, upload by %s\n",
		b.ID, b.Supplier, b.Operator, len(b.Targets), b.Expires.Format(time.DateOnly), b.Deadline().Format(time.DateOnly))
	for _, tg := range b.Targets {
		fmt.Fprintf(stdout, "  %s:%d at %s, %d attempts\n", tg.Endpoint, tg.Port, tg.Addr, len(tg.Challenges))
	}
	if t.After(b.Expires) {
		fmt.Fprintln(stderr, "pqr-onprem: the batch's run window closed on", b.Expires.Format(time.DateOnly), "- ask for a new one")
		return 1
	}
	if args[0] == "verify" {
		fmt.Fprintln(stdout, "the signature verifies")
		return 0
	}
	log := offline.Run(b, bj, func(addr, name string, ch [32]byte) (*e4tls.Record, error) {
		return e4tls.Prove(addr, name, ch, *timeout)
	}, now)
	ok := 0
	for _, e := range log {
		if e.Status == "ok" {
			ok++
		} else {
			fmt.Fprintf(stderr, "  %s attempt %d: %s\n", e.Endpoint, e.N, e.Error)
		}
	}
	if err := os.WriteFile(*out, offline.Encode(log), 0o600); err != nil {
		fmt.Fprintln(stderr, "pqr-onprem:", err)
		return 1
	}
	fmt.Fprintf(stdout, "%d of %d handshakes completed; the run log is %s. Read it, then upload it before %s.\n",
		ok, len(log), *out, b.Deadline().Format(time.DateOnly))
	return 0
}

func open(batchPath, sigPath, keysPath, alg string, v manifest.Verifier) (*offline.Batch, []byte, error) {
	bj, err := os.ReadFile(batchPath)
	if err != nil {
		return nil, nil, err
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return nil, nil, err
	}
	if v == nil {
		kb, err := os.ReadFile(keysPath)
		if err != nil {
			return nil, nil, err
		}
		keys, err := sign.LoadKeys(kb)
		if err != nil {
			return nil, nil, err
		}
		if len(keys) == 0 {
			return nil, nil, errors.New("the keys file holds no export keys")
		}
		v = sign.Verifier(keys)
	}
	b, err := offline.Open(bj, sig, alg, v)
	if err != nil {
		return nil, nil, err
	}
	return b, bj, nil
}
