# Stage 0 acceptance tests

Stage 0 closes when every test passes, or a failed test has a written, dated
fix that does not block Stage 1. Someone other than the builder runs each test
and stores its output as evidence (A-23: `scripts/evidence.sh`).

"In CI" means the check also runs on every pull request; "local" means it ran
in the build workspace on Go 1.24.7 when this stage was built; "after apply"
means it needs the AWS accounts.

| ID | Test | How | Status |
|---|---|---|---|
| A-01 | Organisation | `aws organizations list-accounts`; `aws iam list-organizations-features`; root-access page | after apply (`infra/org`) |
| A-02 | Sign-in | Each person signs in from a fresh browser; export Identity Center MFA settings | after apply; manual-steps C4 |
| A-03 | Guardrails | `scripts/guardrail-negative-tests.sh` with Operator and with Admin, in app and probe | after apply; script ready |
| A-04 | No long-lived human keys | IAM credential report in every account; `scripts/baseline-check.sh` ("no IAM users") | after apply; script ready |
| A-05 | State | Download a state object (ciphertext only); run two plans at once (the second waits for the lock); bucket versioning on | after bootstrap |
| A-06 | OIDC | A job without the `production` environment tries `ci-apply` (refused); a production job succeeds | after bootstrap |
| A-07 | Code rules and pins | Pull request without approval (blocked, once the ruleset is applied); golden test passes on Go 1.27.5; mutation build fails P1a; `govulncheck` clean | passing in CI on Go 1.27.5: golden lists match the plan for P1a, P1b and P1c, and the mutation build fails P1a as it must; `govulncheck` clean. Merge blocking needs the ruleset (`scripts/github/apply-ruleset.sh`) |
| A-08 | Signed deploys | Deploy a signed image (applied by digest); an unsigned one is refused by `cosign verify` | after apply (`deploy` workflow) |
| A-09 | Probe hosts | Describe instances: no key pair, IMDSv2 hop limit 1, only the rules of the security-group table; Session Manager session logged | after apply (`infra/probe`) |
| A-10 | Forward-confirmed reverse DNS | `scripts/fcrdns-check.sh scan.<domain>` | after apply; script ready |
| A-11 | Probe description file | `scripts/probing-check.sh` on the in-use names and the scanner page | responder tests local (`TestProbingTxt`); live after apply |
| A-12 | Our own TLS | `go run ./cmd/selfcheck -host <name>` for each in-use name; `openssl s_client -showcerts` | local against the responder with a P-384 chain (`TestOwnTLS`, selfcheck smoke); P1b needs Go 1.27.5 |
| A-13 | Opt-out | Form for a test domain and a test prefix; signed list within 10 minutes; guard refuses both; tampered or stale lists refused; host stops at 24 hours | local end to end (`TestA13OptOutPipeline`, `TestAcceptRejects`, `TestOptOutEndToEnd`); live timings after apply |
| A-14 | Contacts | Mail each alias; read each account's alternate contacts | after apply; manual-steps A4 |
| A-15 | Email | Send to an outside mailbox (`spf=pass dkim=pass dmarc=pass`); SES simulator bounce and complaint reach the queue within 60 s | after apply |
| A-16 | Certificate search | `ctsmoke` over 50 domains under the discovery role; only that role can read the key | client tests local (`pki/ctsearch`); smoke after apply |
| A-17 | Reference data | Three good runs per source Thursday to Monday; `refdata reproduce -source X -sha Y` for each | runner and reproduction local on the real Chrome Root Store (`refdata` tests); runs after apply |
| A-18 | P-256 index | `refdata show -source ccadb` lists the cross-checks; anchor sets equal, three P-256 roots, subordinates within 10% of 330, golden examples | index and checks local on synthetic CCADB data; the real store gives three P-256 roots (`TestRealStore`); real CCADB after apply |
| A-19 | Freshness alarm | Apply `infra/app` with `-var refdata_stale_hours=0`; the alarm reaches C within 15 minutes; set it back | after apply |
| A-20 | Baseline | `scripts/baseline-check.sh` in every account | after apply; nightly in CI once AWS is ready |
| A-21 | Budgets | Send a test notification from Budgets | after apply |
| A-22 | Counsel | Engagement letter; written decision on scanning conduct | manual (`docs/legal/counsel-brief.md`) |
| A-23 | Evidence | `scripts/evidence.sh <bucket> 2026-12-14 A-*.txt`: one file per test with its SHA-256 in `MANIFEST.sha256` | after apply; script ready |
