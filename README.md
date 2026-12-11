# Third-party PQC readiness rating: platform

One repository for the code, infrastructure, policies, runbooks and evidence
scripts of the third-party post-quantum readiness rating. It is built in the
stages of the engineering, build and deployment plan of 10 December 2026.

**Status: Stage 1 (the free check) is built on Stage 0 (foundations).** A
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
| `store/migrations` | SQL migrations: Stage 0's reference-data tables, Stage 1's free check |
| `infra/` | OpenTofu stacks: `bootstrap`, `org`, `security`, `app`, `probe`, and modules |
| `deploy/scanner/scanner.json` | The scanner identity (description, contacts, Expires) |
| `scripts/` | Acceptance-test and evidence scripts, expiry checks |
| `docs/` | Policies, runbooks, the counsel brief, the email production-access request |

## Developing

The toolchain is pinned in `go.mod` (`toolchain go1.27.5`) and CI builds with
exactly that version. The code uses the Go standard library and one module,
`github.com/lib/pq`, the PostgreSQL driver (`docs/stage1/decisions.md`).

Database tests need a PostgreSQL server where they may create databases, and
the PDF tests the pinned Typst; without them those tests skip (CI requires
both):

```sh
export PQR_TEST_DATABASE_URL="host=localhost port=5432 user=postgres password=postgres dbname=postgres sslmode=disable"
scripts/fetch-typst.sh x86_64 /tmp/bin/typst && export PQR_TYPST=/tmp/bin/typst
go test -race ./...
go test -run TestEndToEnd -v ./freecheck    # a lab check from submission to purge
go test -run TestMatrix -v ./lab            # the twelve lab configurations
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
| `go` | every pull request and push | gofmt, vet, staticcheck, race tests with PostgreSQL 17 and the pinned Typst, golden ClientHello and mutation check on Go 1.27.5, short fuzz runs on every untrusted-input parser, probing.txt expiry |
| `vuln` | every pull request; nightly | govulncheck |
| `infra` | changes to `infra/` | `tofu fmt`, `validate`, misconfiguration scan (exceptions written in `infra/.checkov.yaml`); plans with `ci-plan` once AWS is ready |
| `build` | push to `main` (approval) | reproducible images with ko, CycloneDX SBOM, cosign signatures with a KMS key, immutable tags |
| `deploy` | after `build` (approval) | plans with the new digests, verifies signatures, applies exactly the reviewed plan, runs the canary and rolls back web and worker if it fails |
| `nightly` | 02:00 UTC | drift plans, baseline check, expiry checks, ten-minute fuzz runs, 2,000 random hierarchies |
| `refresh-pins` | weekly | Public Suffix List, base image digest, AMIs, as a pull request |

Jobs that need AWS run only when the repository variable `AWS_READY` is
`true`. Actions are pinned to full commit hashes, and every workflow starts
with no token permissions.

This platform was built with Claude, an AI model made by Anthropic, from plans
also prepared with Claude.
