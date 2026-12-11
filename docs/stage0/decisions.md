# Stage 0: where the build differs from the plan, and why

The Stage 0 plan (`pqc_rating_stage0_foundations.tex`) was followed except
where building it turned up a better or necessary choice. Each difference is
listed here so a reviewer can disagree with it.

## Findings from real data

- **Chromium ships a second certificate file.** `root_store.textproto` refers
  to certificates in both `root_store.certs` and `additional.certs` (159
  certificates). Fifteen `additional_certs` entries are TLS trust anchors,
  including Google's WR1, WR2, WE1 to WE4 and AE1 intermediates. The plan
  named only `root_store.certs`; the loader and the fetch job read both, and a
  test proves the store does not load without the second file.
- **The P-256 cross-check counts roots.** On the copy of 11 December the store
  has exactly three P-256 roots (Amazon Root CA 3, GlobalSign ECC Root CA R4,
  e-Szigno Root CA 2017), the count Chrome published, plus five P-256
  intermediates that Chrome trusts directly as additional anchors. The
  cross-check compares the roots with "three" and reports the intermediates
  separately.
- **More constraint fields.** `ConstraintSet` now has serial and
  validity-start constraints the plan's table did not list. The loader knows
  all of them and refuses a store with a constraint field it does not know,
  because an unknown constraint could narrow an anchor without our knowing.

## Engineering choices

- **Standard library only.** The Go module proxy is not reachable from the
  build workspace, and probe hosts face hostile servers, so the code uses no
  third-party Go modules. In place of the plan's libraries:
  - `internal/awsapi`: SigV4 (checked against AWS's published signature
    examples), the credential chain and the few KMS, SQS, S3, CloudWatch,
    Route 53 and Secrets Manager calls Stage 0 makes. Moving to the AWS SDK
    later is a change behind small interfaces.
  - `pki/textproto`: a strict text-format parser in place of generated
    protobuf code and `prototext`.
  - `pki/psl`: the Public Suffix List compiled in and refreshed by a weekly
    pull request, in place of `golang.org/x/net/publicsuffix`.
  - `pki/acme`: a minimal RFC 8555 client for the scanner certificate.
- **Toolchain and local testing.** `go.mod` pins `go 1.27.0` and
  `toolchain go1.27.5`. The build workspace had Go 1.24.7, so tests ran
  locally against a copy of `go.mod` with a lower go line; CI runs the pinned
  toolchain and checks that it is exactly 1.27.5. Code that depends on the
  release (the `//go:debug` pin, `ConnectionState.CurveID`, the CNSA-level
  hybrid group) is gated by build tags, and the golden table is keyed by the
  exact Go version, so a toolchain bump fails until its entry is reviewed.
- **The Go 1.27.5 golden entry came from the plan's reading of the source,
  and the first CI run confirmed it** (run 48861374886, 11 December 2026,
  artefact `golden-clienthello`). With the pin, P1a sent groups 11EC, 001D,
  0017, 0018 and shares 11EC, 001D; P1b sent 11ED and 11ED; P1c sent 001D,
  0017, 0018 and 001D, exactly as tabled. Without the pin (the mutation
  build), P1a's groups became 11EC, 0018, 001D, 0017, which the golden test
  catches, and Go's unpinned default sent groups 11EC, 11EB, 11ED, 0018,
  0019, 001D, 0017 with shares 11EC and 0018, the plan's "Go default" row.
- **Deny-list signatures use KMS message type DIGEST.** The signature is
  still ECDSA P-384 over SHA-384 of the canonical bytes, as planned; signing
  the digest avoids KMS's 4 KB limit on raw messages.
- **One signed object.** The list and its signature are published together in
  `denylist/signed.json`, so a host can never read a new list with an old
  signature. Each serial is claimed with a conditional write to
  `denylist/archive/<serial>.json`: two publishers that race cannot both win,
  and the loser leaves its opt-out messages on the queue.
- **Very broad opt-outs wait for review.** A request for a whole public suffix
  (`co.uk`, `s3.amazonaws.com`) or a prefix wider than /16 (IPv4) or /32
  (IPv6) is held for M rather than applied at once: a single form post must
  not be able to stop all measurement. Everything narrower applies at once,
  unverified, as planned.
- **Freshness alarm.** CloudWatch limits an alarm's evaluation window to one
  day, so "no good run for 48 hours" is a metric the jobs publish
  (`HoursSinceGoodRun`) with a daily alarm; a day with no run at all also
  alarms.
- **State key by alias ARN.** Every stack names the state key as
  `arn:aws:kms:us-east-1:<management>:alias/tofu-state`, derived from
  `config.json`, so saved plans apply without extra variables.
- **Member CI roles come from the bootstrap stack** through OpenTofu's
  provider `for_each` and `OrganizationAccountAccessRole`, so they too live in
  encrypted, locked state.
- **Two approvals per release.** The plan lets only `ci-apply` push images and
  applies only the plan the reviewer saw. So `build` (sign and push) and
  `deploy`'s apply both run in the `production` environment, and the reviewer
  sees the deploy plan before the second approval.
- **Second-phase security delegations.** Threat detection and the access
  analyser are delegated after the security account has its detectors
  (`security_delegated` in `config.json`), which avoids a creation-order loop.
- **Branch ruleset as code, not applied.** `.github/rulesets/main.json`
  requires an approval from someone other than the author and signed commits;
  applied to a one-person repository it would block every merge. An owner
  applies it with `scripts/github/apply-ruleset.sh` once a second reviewer
  exists.
