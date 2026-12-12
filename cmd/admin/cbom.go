package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/tools/files"
	"github.com/paymanprime/rating_pqc/internal/tools/ourcbom"
	"github.com/paymanprime/rating_pqc/verify/cbom"
	"github.com/paymanprime/rating_pqc/verify/cbom/schema"
)

// cbomCmd writes the CBOM of our own public endpoints from what they serve
// now, and checks it with our verifier against what was fetched. Upload it
// to our own supplier file, where the verifiers check it against
// monitoring like any supplier's (docs/stage4/manual-steps.md).
//
//	admin cbom -endpoints pqr.example:443,scan.pqr.example:443 -version R2 -out FILE
func cbomCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("cbom", flag.ExitOnError)
	endpoints := fs.String("endpoints", "", "our public TLS endpoints, host:port, comma-separated")
	version := fs.String("version", "", "the release")
	out := fs.String("out", "-", "where the CBOM goes")
	_ = fs.Parse(args)
	if *endpoints == "" || *version == "" {
		return errors.New("cbom -endpoints host:443,... -version R2 [-out FILE]")
	}
	var eps []ourcbom.Endpoint
	var obs []cbom.Observed
	for _, e := range strings.Split(*endpoints, ",") {
		ep, err := ourcbom.Fetch(ctx, strings.TrimSpace(e), ourcbom.Groups)
		if err != nil {
			return fmt.Errorf("%s: %w", e, err)
		}
		eps = append(eps, *ep)
		o := cbom.Observed{Endpoint: ep.Name, Protocol: "tls", Groups: ourcbom.Groups}
		for _, c := range ep.Chain {
			o.CertSHA256 = append(o.CertSHA256, fingerprint(c.Raw))
		}
		obs = append(obs, o)
	}
	b, err := ourcbom.Build("PQC supplier ratings", *version, eps, time.Now())
	if err != nil {
		return err
	}
	file, _ := schema.ForSpec("1.7")
	if errs, err := schema.Validate(file, b); err != nil || len(errs) > 0 {
		return fmt.Errorf("our CBOM is not schema-valid: %v %v", err, errs)
	}
	r, err := cbom.Verify(b, obs)
	if err != nil {
		return err
	}
	if !r.E3 {
		return fmt.Errorf("our CBOM is not E3 under our own verifier: %+v", r.Findings)
	}
	fmt.Fprintf(os.Stderr, "cbom: %d endpoints; E3 against what they serve now. Upload it to our own supplier file to check it against monitoring.\n", len(eps))
	return files.Default.Write(ctx, *out, "application/json", b)
}

func fingerprint(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}
