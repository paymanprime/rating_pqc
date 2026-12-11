# Third-party PQC readiness rating: platform

One repository for the code, infrastructure, policies, runbooks and evidence
scripts of the third-party post-quantum readiness rating. It is built in the
stages of the engineering, build and deployment plan of 10 December 2026.

**Status: Stage 0 (foundations) is built.** Stage 0 builds nothing a customer
sees and everything a customer relies on: four AWS accounts with guardrails,
probe hosts that identify themselves, an opt-out that stops scanning within
one business day, authenticated email, certificate-search access, a pipeline
with a pinned Go toolchain and signed images, and daily reference-data jobs
checked against published counts.

- What people must do (accounts, keys, quotas, counsel), in order:
  [`docs/stage0/manual-steps.md`](docs/stage0/manual-steps.md)
- The 23 acceptance tests and where each stands:
  [`docs/stage0/acceptance.md`](docs/stage0/acceptance.md)
- Where the build differs from the plan, and why:
  [`docs/stage0/decisions.md`](docs/stage0/decisions.md)

## Layout

| Path | What it is |
|---|---|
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
| `store/migrations` | SQL applied when Stage 1 creates the database |
| `infra/` | OpenTofu stacks: `bootstrap`, `org`, `security`, `app`, `probe`, and modules |
| `deploy/scanner/scanner.json` | The scanner identity (description, contacts, Expires) |
| `scripts/` | Acceptance-test and evidence scripts, expiry checks |
| `docs/` | Policies, runbooks, the counsel brief, the email production-access request |

## Developing

The toolchain is pinned in `go.mod` (`toolchain go1.27.5`) and CI builds with
exactly that version. The code uses only the Go standard library.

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
| `go` | every pull request and push | gofmt, vet, staticcheck, race tests, golden ClientHello and mutation check on Go 1.27.5, short fuzz runs, probing.txt expiry |
| `vuln` | every pull request; nightly | govulncheck |
| `infra` | changes to `infra/` | `tofu fmt`, `validate`, misconfiguration scan (exceptions written in `infra/.checkov.yaml`); plans with `ci-plan` once AWS is ready |
| `build` | push to `main` (approval) | reproducible images with ko, CycloneDX SBOM, cosign signatures with a KMS key, immutable tags |
| `deploy` | after `build` (approval) | plans with the new digests, verifies signatures, applies exactly the reviewed plan |
| `nightly` | 02:00 UTC | drift plans, baseline check, expiry checks |
| `refresh-pins` | weekly | Public Suffix List, base image digest, AMIs, as a pull request |

Jobs that need AWS run only when the repository variable `AWS_READY` is
`true`. Actions are pinned to full commit hashes, and every workflow starts
with no token permissions.

This platform was built with Claude, an AI model made by Anthropic, from plans
also prepared with Claude.
