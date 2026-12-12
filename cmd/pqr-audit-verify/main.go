// Command pqr-audit-verify checks an export of an organisation's audit log
// (Stage 6 plan, "Verification"): that each line is a pqr-audit/1 OCSF API
// Activity event whose SIEM fields agree with its chained record; that the
// records belong to the organisation, in sequence, from the anchor; every
// hash and link; and every checkpoint's signature and hash. It is published
// with the verifier package (auditlog), and needs no network.
//
//	pqr-audit-verify -tenant ID -keys export-keys.json -export audit.jsonl -checkpoints checkpoints.json
//	                 [-after SEQ -anchor HASH]
//
// -keys is the file published at /export-keys.json. For an incremental
// export, -after and -anchor are the last record you verified and its hash.
// Exit codes: 0 the export verifies, 1 it does not, 2 usage.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/paymanprime/rating_pqc/auditlog"
	"github.com/paymanprime/rating_pqc/export/sign"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqr-audit-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := fs.String("tenant", "", "the organisation's identifier (tenant_id)")
	keysPath := fs.String("keys", "", "the published keys file (export-keys.json)")
	exportPath := fs.String("export", "", "the export: OCSF JSON lines")
	cpPath := fs.String("checkpoints", "", "the checkpoints file")
	after := fs.Int64("after", 0, "the last record verified before this export (0: from the start)")
	anchor := fs.String("anchor", "", "that record's hash, in hex")
	if err := fs.Parse(args); err != nil || *tenant == "" || *keysPath == "" || *exportPath == "" {
		fmt.Fprintln(stderr, "usage: pqr-audit-verify -tenant ID -keys export-keys.json -export audit.jsonl [-checkpoints checkpoints.json] [-after SEQ -anchor HASH]")
		return 2
	}
	a := auditlog.Anchor{Hash: auditlog.Genesis}
	if *after > 0 {
		h, err := hex.DecodeString(*anchor)
		if err != nil || len(h) != 32 {
			fmt.Fprintln(stderr, "-anchor is the 64-hex-digit hash of record -after")
			return 2
		}
		a = auditlog.Anchor{Seq: *after, Hash: h}
	}
	kb, err := os.ReadFile(*keysPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	keys, err := sign.LoadAuditKeys(kb)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	var cps []auditlog.Checkpoint
	if *cpPath != "" {
		b, err := os.ReadFile(*cpPath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		// The checkpoints file as the portal and the API give it, or a bare list.
		var wrapped struct {
			Checkpoints []auditlog.Checkpoint `json:"checkpoints"`
		}
		if err := json.Unmarshal(b, &wrapped); err == nil && wrapped.Checkpoints != nil {
			cps = wrapped.Checkpoints
		} else if err := json.Unmarshal(b, &cps); err != nil {
			fmt.Fprintln(stderr, "the checkpoints file is not JSON checkpoints:", err)
			return 2
		}
	}
	f, err := os.Open(*exportPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	defer f.Close()
	rep, err := auditlog.Verify(f, *tenant, a, cps, sign.AuditVerifier(keys))
	if err != nil {
		fmt.Fprintf(stdout, "FAILED after %d records: %v\n", rep.Records, err)
		return 1
	}
	fmt.Fprintf(stdout, "verified: records %d to %d (%d); %d checkpoints matched; signed through %d; %d records after it are chained but not yet signed\n",
		rep.First, rep.Last, rep.Records, rep.Checkpoints, rep.SignedThrough, rep.Unsigned)
	fmt.Fprintf(stdout, "head: %d %s (keep it: the next export verifies from it)\n", rep.Last, hex.EncodeToString(rep.Head))
	return 0
}
