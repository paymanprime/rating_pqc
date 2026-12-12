# Third-party PQC readiness rating: platform

One repository for the code, infrastructure, policies, runbooks and evidence
scripts of the third-party post-quantum readiness rating. It is built in the
stages of the engineering, build and deployment plan of 10 December 2026.

**Status: Stage 6 (the Enterprise tier, the data API, the on-premises
verifier, SOC 2 Type II; R4) is built on Stage 5 (assurance and Europe),
Stage 4 (verified evidence, R2), Stage 3 (monitoring and scoring, R1),
Stage 2 (probe set R0.1), Stage 1 (the free check) and Stage 0
(foundations).** Stage 6 gives Enterprise buyers custom profiles (checked,
previewed and approved by a second owner), users and roles that follow
their directory through the broker within five minutes, and an audit log
in a chain of their own with hourly signed checkpoints, exported to their
SIEM and checked with a published verifier. Rating and risk platforms read
suppliers' graded evidence through a licensed, metered data API, only
under each supplier's grant. Buyers and suppliers prove endpoints we
cannot reach with a signed batch run inside their network. The SOC 2
Type II window is checked for holes weekly, and availability and freshness
are measured and alarmed.

- Stage 6: [`docs/stage6/manual-steps.md`](docs/stage6/manual-steps.md),
  [`docs/stage6/acceptance.md`](docs/stage6/acceptance.md) (X-01 to X-11),
  [`docs/stage6/decisions.md`](docs/stage6/decisions.md),
  [`docs/stage6/configuration.md`](docs/stage6/configuration.md), and the
  runbooks [`audit`](docs/runbooks/audit.md),
  [`directory-sync`](docs/runbooks/directory-sync.md),
  [`data-api`](docs/runbooks/data-api.md),
  [`onprem`](docs/runbooks/onprem.md) and
  [`availability`](docs/runbooks/availability.md).

Stage 5 added method 1.1, which scores the keys that sign a supplier's
identity tokens and its DNS zone, detects Merkle Tree Certificates and
brings the NIST IR 8547 profile, announced with a back-test and individual
notices. It added a European stack in eu-central-1 that keeps European
tenants' data there and shares only public observations and the region
directory with the US, guarded on every migration; requests reaching the
wrong stack are redirected or answered 421. Buyers can push grades and
actions into ServiceNow. An evidence analyst grades the queue, a signer
re-grades a 10% blind sample weekly, and SOC 2's control matrix, restore
drills, a disclosure policy and standing tests in stable Chrome round out
the operations.

- Stage 5: [`docs/stage5/manual-steps.md`](docs/stage5/manual-steps.md),
  [`docs/stage5/acceptance.md`](docs/stage5/acceptance.md) (X-01 to X-11),
  [`docs/stage5/decisions.md`](docs/stage5/decisions.md),
  [`docs/stage5/configuration.md`](docs/stage5/configuration.md), the bug
  bounty's scope [`docs/policy/bug-bounty.md`](docs/policy/bug-bounty.md),
  and the runbooks [`residency`](docs/runbooks/residency.md),
  [`eu-migration`](docs/runbooks/eu-migration.md),
  [`restore-drill`](docs/runbooks/restore-drill.md),
  [`connector`](docs/runbooks/connector.md),
  [`method-notice`](docs/runbooks/method-notice.md) and
  [`double-grading`](docs/runbooks/double-grading.md).

Stage 4 lets a supplier prove its claims instead of
asserting them: a signed handshake from a container the supplier runs (E4),
a CycloneDX CBOM, a server configuration or a CMVP certificate checked
against what we observe (E3), and an extraction agent that proposes answers
from documents for the signer to decide. Suppliers can dispute findings on
business-day clocks. Buyers get a regulator pack signed with ML-DSA-65 (with
verifiers in Go and Python), a REST API with keys and signed webhooks,
single sign-on and passkeys, and method 1.0.

- Stage 4: [`docs/stage4/manual-steps.md`](docs/stage4/manual-steps.md),
  [`docs/stage4/acceptance.md`](docs/stage4/acceptance.md) (W-01 to W-15),
  [`docs/stage4/decisions.md`](docs/stage4/decisions.md),
  [`docs/stage4/configuration.md`](docs/stage4/configuration.md), and the
  runbooks [`regulator-pack`](docs/runbooks/regulator-pack.md),
  [`webhooks`](docs/runbooks/webhooks.md),
  [`disputes`](docs/runbooks/disputes.md), [`agent`](docs/runbooks/agent.md)
  and [`v6-day`](docs/runbooks/v6-day.md).

Stage 3 is
the product buyers pay for. A buyer imports its suppliers; we find their
endpoints, monitor them daily from three regions (TLS, SSH, mail, DNSSEC and
identity providers), and ask each supplier for evidence by email through a
portal whose uploads are converted in a sandbox with no route out. A signer
grades the evidence, and the scoring engine (method 0.9, three profiles)
rates each supplier with an interval and places it in a triage list. Every
table of customer data is isolated by tenant with row security, and every
feature is switched per buyer.

- Stage 3: [`docs/stage3/manual-steps.md`](docs/stage3/manual-steps.md),
  [`docs/stage3/acceptance.md`](docs/stage3/acceptance.md) (U-01 to U-17),
  [`docs/stage3/decisions.md`](docs/stage3/decisions.md),
  [`docs/stage3/configuration.md`](docs/stage3/configuration.md), and the
  runbooks [`conversion`](docs/runbooks/conversion.md) and
  [`monitoring`](docs/runbooks/monitoring.md).

Stage 2 gives the probes their own TLS hello
codec, so the free check can say how a server chooses its key exchange (P4),
whether a network path loses large or post-quantum hellos (the drop test),
and whether a server still accepts the obsolete draft hybrid. It keeps
verifiable records of handshakes, runs the lab configurations on every probe
change, and checks each new prober against 500 public endpoints and against
OpenSSL before release. Everything it added is behind the `probe_set_r01`
flag.

- Stage 2: [`docs/stage2/manual-steps.md`](docs/stage2/manual-steps.md),
  [`docs/stage2/acceptance.md`](docs/stage2/acceptance.md) (U-01 to U-14),
  [`docs/stage2/decisions.md`](docs/stage2/decisions.md),
  [`docs/stage2/configuration.md`](docs/stage2/configuration.md), the sample
  report [`docs/stage2/sample-report.pdf`](docs/stage2/sample-report.pdf), and
  the runbooks [`record-check`](docs/runbooks/record-check.md),
  [`lab-failure`](docs/runbooks/lab-failure.md),
  [`panel-and-v1b`](docs/runbooks/panel-and-v1b.md) and
  [`probe-set-release`](docs/runbooks/probe-set-release.md).

Stage 1 is the free check. A
buyer enters up to 50 supplier domains and a work email; after a
confirmation click we find the public HTTPS endpoints behind them, measure
each from identified probe hosts in two regions, and email a report within
the hour: which endpoints Chrome and Edge are expected to show a full-page
warning on from 15 March 2027 (the P-256 CA rule), and which already offer
hybrid post-quantum key exchange.

- Stage 1: [`docs/stage1/manual-steps.md`](docs/stage1/manual-steps.md),
  [`docs/stage1/acceptance.md`](docs/stage1/acceptance.md) (T-01 to T-16),
  [`docs/stage1/decisions.md`](docs/stage1/decisions.md),
  [`docs/stage1/configuration.md`](docs/stage1/configuration.md), and the
  runbooks [`free-check`](docs/runbooks/free-check.md) and
  [`launch-day`](docs/runbooks/launch-day.md).

Stage 0 built nothing a customer sees and everything a customer relies on:
four AWS accounts with guardrails, probe hosts that identify themselves, an
opt-out that stops scanning within one business day, authenticated email,
certificate-search access, a pipeline with a pinned Go toolchain and signed
images, and daily reference-data jobs checked against published counts.

- What people must do (accounts, keys, quotas, counsel), in order:
  [`docs/stage0/manual-steps.md`](docs/stage0/manual-steps.md)
- The 23 acceptance tests and where each stands:
  [`docs/stage0/acceptance.md`](docs/stage0/acceptance.md)
- Where the build differs from the plan, and why:
  [`docs/stage0/decisions.md`](docs/stage0/decisions.md)

## Layout

| Path | What it is |
|---|---|
| `cmd/web` | Stage 1: the free check's site, terminating TLS behind the load balancer (PROXY protocol v2) |
| `cmd/worker` | Stage 1: the job queue, watchdog, canary, purge and results-events consumer |
| `cmd/prober` | Stage 1: the probing daemon on every probe host |
| `cmd/admin` | Stage 1: migrations, flags, reviews, reruns, lab checks, the canary, the hand-check and load-test tools |
| `cmd/lab` | Stage 1: the lab host serving the twelve lab configurations |
| `cmd/handcheck`, `cmd/loadtest` | Stage 1: the hand check (T-07) and the load test (T-12); also `admin handcheck`, `admin loadtest` |
| `classify` | Stage 1: paths, constraint sets, classes A to E, findings and the report wording |
| `discovery` | Stage 1: the normaliser and IDNA, certificate search with its budget and cache, DNS with CNAME chains, ranking |
| `probe/tlsprobe`, `probe/ratelimit`, `probe/aia`, `probe/prober`, `probe/probemsg` | Stage 1: one handshake and its transcript; the conduct limits; issuer fetches; the daemon; the messages and result objects |
| `freecheck` | Stage 1: the pipeline, from verification to purge, and the canary |
| `report` | Stage 1: HTML, CSV, JSON and PDF (Typst) from one model, the manifest and the emails |
| `web/site` | Stage 1: the form, verification, status and report pages |
| `lab` | Stage 1: the lab PKI and its expectations |
| `store`, `internal/jobq`, `internal/appenv` | Stage 1: migrations; the job queue; configuration |
| `probe/hello` | Stage 2: the hello codec: any TLS 1.2 or 1.3 ClientHello with real shares, and a strict parser of the server's first answer |
| `probe/policy`, `probe/codecprobe` | Stage 2: the P4 classifier; the codec probes (P4, the drop and draft tests, the TLS 1.2 hello, P2) and their decisions |
| `probe/record` | Stage 2: handshake records and the offline checker (the TLS 1.3 key schedule, AES-GCM and ChaCha20-Poly1305, and ECDSA, RSA-PSS, Ed25519 and ML-DSA signatures) |
| `classify` (Stage 2) | The findings POL, SPLIT, PQLOST and DRAFT, and the cause on PQF |
| `lab/stage2`, `cmd/labrun`, `cmd/labgo` | Stage 2: 40 lab configurations as containers with expected files, the runner, and Go servers in fixed modes |
| `internal/tools/panel`, `internal/tools/v1b`, `internal/tools/files` | Stage 2: the regression panel, the field-agreement test V1(b) with the Radar cross-check, and where the admin tools keep their files (`admin panel`, `admin v1b`, `prober v1b`) |
| `cmd/responder` | Runs on every probe host: RFC 9511 probe description file, scanner page, `ips.txt`/`ips.json`, opt-out form |
| `cmd/denylist` | Publishes the signed deny list every five minutes; review commands for held requests and removals |
| `cmd/refdata` | Daily reference-data jobs (Chrome Root Store, CCADB P-256 index, CDN ranges); `reproduce` re-derives any snapshot from its stored bytes |
| `cmd/certrenew` | Renews the scanner certificate (Let's Encrypt, DNS-01, ECDSA P-384) |
| `cmd/ctsmoke` | Measures the certificate-search API on a list of domains (A-16) |
| `cmd/selfcheck` | Runs our own check on our own endpoints (A-12) |
| `probe/tlsconfig` | Pinned probe configurations P1a/P1b/P1c, ClientHello capture and parser, golden and mutation tests |
| `probe/guard` | Address guard: no private, reserved or special-purpose space |
| `probe/optout`, `probe/denylist` | Opt-out requests; the signed deny list, its verifier and the fail-closed guard |
| `pki/rootstore`, `pki/textproto` | Chrome Root Store loader and its text-format parser |
| `pki/ccadb`, `pki/cdnranges`, `pki/psl`, `pki/keyclass` | CCADB reports and the P-256 CA index; CDN ranges; Public Suffix List; key classes |
| `pki/ctsearch`, `pki/acme` | Certificate-search client with self-limiting; minimal ACME client |
| `refdata` | Job runner: raw bytes stored by SHA-256, invariants, last good copy, freshness metrics |
| `internal/awsapi`, `internal/denylistpub` | Small AWS client (SigV4); the deny-list publishing task |
| `web/responder` | The responder's handlers, certificate reloading and our own chain rules |
| `store/migrations` | SQL migrations: Stage 0's reference-data tables, Stage 1's free check, Stage 2's probe set, codec observations and records, Stage 3's tenancy schema and policies (0004), monitoring (0005) and ratings (0006), Stage 4's evidence, disputes, exports, API and sign-in (0007), Stage 5's method 1.1 and residency (0008), connector (0009) and double grading (0010), Stage 6's custom profiles (0011), audit chain (0012), directory sync (0013), data API (0014), on-premises verifier (0015) and freshness (0016) |
| `tenancy` | Stage 3: principals, the per-transaction context, the audit chain, and the database isolation matrix (U-01) |
| `web/app` | Stage 3: the buyer app (`/app/`), the supplier portal (`/portal/`), the signer's grading queue (`/staff/`), sign-in by email link, the triage list |
| `evidence` | Stage 3: the question bank, supplier import and attribution, campaigns and reminders, upload and mail events |
| `convert`, `cmd/convert` | Stage 3: the sandbox converter (PDF and images to page images and text, under resource limits) and its network check |
| `monitor`, `monitor/sched` | Stage 3: the daily plan, dispatch under the conduct limits, ingest, the three-region majority and change confirmation, V4's rounds |
| `probe/sshprobe`, `probe/mailprobe`, `probe/dnskey`, `probe/oidcprobe` | Stage 3: the SSH, mail (STARTTLS), DNSKEY and identity-provider probes; `probe/prober` runs them for monitoring |
| `score` | Stage 3: the scoring engine (method 0.9), the three profiles, triage |
| `ratings` | Stage 3: snapshots, ratings and their exact bits, re-scoring jobs, rating emails, recomputation (`admin ratings recompute`) |
| `internal/tools/tenants`, `internal/tools/validation` | Stage 3: `admin tenant` (tenants, flags, owners); `admin v2` (attribution labelling and scoring) and `admin v4` (stability rounds and analysis) |
| `probe/e4tls`, `cmd/pqr-evidence` | Stage 4: the supplier's signed-handshake container (TLS and SSH) and its checker |
| `verify/e4`, `verify/e3`, `verify/cbom`, `verify/config`, `verify/cmvp` | Stage 4: E4 checks; the E3 verifiers (CBOM with its schema validator, configuration exports, CMVP certificates) against monitoring |
| `agent`, `agent/guard`, `cmd/agent` | Stage 4: the extraction agent, its guard, and the adversarial corpus |
| `dispute` | Stage 4: disputes, business-day clocks, re-measurement, corrections |
| `score` (method 1.0), `buyer` | Stage 4: method 1.0; the buyer operations the app and the API share |
| `export`, `export/manifest`, `export/sign`, `export/pack`, `cmd/packsigner`, `cmd/pqr-verify`, `tools/verify_pack.py` | Stage 4: regulator packs, the ML-DSA-65 signing service and the two verifiers |
| `web/api`, `web/api/apiauth`, `webhook` | Stage 4: the REST API (OpenAPI 3.1), keys, rate limits, signed webhooks |
| `web/webauthn` | Stage 4: passkeys (WebAuthn) |
| `internal/tools/validation`, `internal/tools/ourcbom` | Stage 4: V3 (blind grading), V5, V6 (the Chrome harness), V7; our own CBOM (`admin cbom`) |
| `score` (method 1.1), `probe/dnskey`, `probe/samlmeta`, `probe/idpfind`, `probe/mtc` | Stage 5: method 1.1 with token-signing and DNSSEC key sets, the NIST IR 8547 profile; the DNSSEC, SAML metadata and identity-provider readers; the MTC detector |
| `residency`, `region`, `internal/tools/tenants` (move) | Stage 5: what crosses between the stacks and its guard; region routing; moving a tenant between the stacks |
| `connector` | Stage 5: the ServiceNow connector |
| `grading` | Stage 5: double grading's sample and weekly agreement |
| `internal/tools/drill`, `compliance/controls` | Stage 5: the restore drill and its rehearsal; the SOC 2 control matrix and evidence freshness |
| `profileadmin`, `score` (custom profiles) | Stage 6: custom profiles: the rules, the upgrade check, versions, the preview and approval |
| `auditlog`, `auditchain`, `cmd/pqr-audit-verify` | Stage 6: the audit chain's published verifier and OCSF export; checkpoints, delivery and the nightly check; the verifier's command |
| `dirsync` | Stage 6: directory sync: the reconciler, the broker's Events API and listings, the mirror and its effect, mass-removal holds, the nightly comparison |
| `platform`, `web/data` | Stage 6: the data API: platform keys and transactions, metering and Stripe, and `/data/v1` with its specification |
| `offline`, `cmd/pqr-onprem` | Stage 6: the on-premises verifier: batches, run logs and their check; the bundle operators run |
| `compliance/controls` (period) | Stage 6: SOC 2 Type II populations and the holes in them |
| `infra/` | OpenTofu stacks: `bootstrap`, `org`, `security`, `app` (production, and staging as a workspace), `eu` (Stage 5's European stack, likewise), `probe`, `sandbox` (with an `eu` workspace), and modules |
| `deploy/scanner/scanner.json` | The scanner identity (description, contacts, Expires) |
| `scripts/` | Acceptance-test and evidence scripts, expiry checks |
| `docs/` | Policies, runbooks, the counsel brief, the email production-access request |

## Developing

The toolchain is pinned in `go.mod` (`toolchain go1.27.5`) and CI builds with
exactly that version. The code uses the Go standard library and one module,
`github.com/lib/pq`, the PostgreSQL driver (`docs/stage1/decisions.md`).

Database tests need a PostgreSQL server where they may create databases, the
PDF tests the pinned Typst, and the conversion tests Poppler (`pdfinfo`,
`pdftoppm`, `pdftotext`); without them those tests skip (CI requires all
three):

```sh
export PQR_TEST_DATABASE_URL="host=localhost port=5432 user=postgres password=postgres dbname=postgres sslmode=disable"
scripts/fetch-typst.sh x86_64 /tmp/bin/typst && export PQR_TYPST=/tmp/bin/typst
go test -race ./...
go test -run TestEndToEnd -v ./freecheck    # a lab check from submission to purge
go test -run TestMatrix -v ./lab            # the twelve lab configurations
go test -run TestRouteMatrix -v ./web/app   # every route as every role of two tenants
go test -run TestWorkedExample -v ./score   # the method's worked example
```

```sh
go vet ./...
go test -race ./...
go test -run TestGoldenClientHello -v ./probe/tlsconfig        # pinned ClientHello lists
go test -tags pqr_mutation -run TestMutationIsDetected ./probe/tlsconfig
go test -run '^$' -fuzz FuzzAccept -fuzztime 30s ./probe/denylist
```

Run the responder locally with a directory holding `fullchain.pem` and
`privkey.pem` (P-384 leaf):

```sh
jq '. + {addresses: [], cert: {dir: "/path/to/certs"}, listen_https: ":8443", listen_http: ":8080"}' \
  deploy/scanner/scanner.json > /tmp/responder.json
RESPONDER_CONFIG=/tmp/responder.json go run ./cmd/responder
go run ./cmd/selfcheck -host scan.pqr.example -addr 127.0.0.1:8443
```

## Infrastructure

Shared settings live in `infra/config.json` (domain, account IDs, people,
GitHub IDs). Every stack keeps its own state in one versioned bucket, locked
with S3's native lock file and encrypted on the client with AES-GCM under a
KMS key. Apply order and the manual steps around it are in
`docs/stage0/manual-steps.md`.

## Continuous integration

| Workflow | Runs on | Does |
|---|---|---|
| `go` | every pull request and push | gofmt, vet, staticcheck, race tests with PostgreSQL 17, Poppler, LibreOffice, Chrome, Python's ML-DSA, the pinned Typst and BIND (the DNSSEC lab), golden ClientHello and mutation check on Go 1.27.5, the scoring engine under arm64 emulation, short fuzz runs on every untrusted-input parser, probing.txt expiry; an `arm64` job runs the engine natively; a `residency` job runs two PostgreSQL 16 clusters with logical replication and rehearses the restore drill |
| `vuln` | every pull request; nightly | govulncheck |
| `infra` | changes to `infra/` | `tofu fmt`, `validate`, misconfiguration scan (exceptions written in `infra/.checkov.yaml`); plans with `ci-plan` once AWS is ready |
| `build` | push to `main` (approval) | reproducible images with ko, CycloneDX SBOM, cosign signatures with a KMS key, immutable tags; the supplier's container for arm64 and amd64 in the public registry, signed and attested |
| `deploy` | after `build` (approval) | plans with the new digests, verifies signatures, applies exactly the reviewed plan, runs the canary and rolls back web and worker if it fails |
| `lab` | every pull request (runs the lab when probes, classifier or lab change); push to `main`; nightly | builds the lab's images from pinned sources and runs configurations 1 to 47 against their expected files (32 to 40 gate from Stage 3; 41 to 47 and the configuration exports from Stage 4) |
| `agent` | changes to the agent or its corpus | the adversarial corpus against the configured model (W-07) |
| `nightly` | 02:00 UTC | drift plans, baseline check, expiry checks, ten-minute fuzz runs, 2,000 random hierarchies, the static OpenSSL cross-build and the V1(b) harness against OpenSSL 3.6 |
| `standing` | Mondays; nightly | each dated rule's lab chain in the runner's stable Chrome against the recorded expectation; the DNSSEC lab, SAML and identity-provider fixtures and the MTC detector (with live endpoints once configured) |
| `refresh-pins` | weekly | Public Suffix List, base image digests (ko's and the lab's), AMIs, as a pull request |

Jobs that need AWS run only when the repository variable `AWS_READY` is
`true`. Actions are pinned to full commit hashes, and every workflow starts
with no token permissions.

This platform was built with Claude, an AI model made by Anthropic, from plans
also prepared with Claude.
