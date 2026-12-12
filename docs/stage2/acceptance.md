# Stage 2 acceptance tests

All fourteen must pass before probe set R0.1 is turned on (Stage 2 plan,
"Acceptance tests" and "Release"). Someone other than the builder runs each
test that is not automatic and keeps its output as evidence in the release
record.

"In CI" means the check runs on every pull request on Go 1.27.5 with
PostgreSQL 17 and the pinned Typst, which may not skip. "Lab" means the lab
workflow (`.github/workflows/lab.yml`): configurations 1 to 31 as containers
on one Compose network, on every change to the probe packages and nightly.
"After deploy" needs production with `probe_set_r01` off; the commands are in
`manual-steps.md`.

| ID | Test | Passes when | How, and status |
|---|---|---|---|
| U-01 | Every generated share has the size in the plan's group table | All sizes equal | In CI: `probe/hello` `TestSharesHaveRFCSizes` |
| U-02 | The codec's hellos against Go's server | Every answer as listed | In CI: `probe/hello` `TestAgainstGoServer`, `TestTLS12OnlyHello`, `TestBadSharesRefused`, `TestDropDesign`. Expectations follow Go's default client groups, so the test holds on Go 1.24 and on 1.27, where MLKEM1024 is supported but not offered by default |
| U-03 | Parser fuzzing | No panic; no accepted share of the wrong length | In CI: `FuzzRead` 20 s per run and 10 minutes nightly. `FuzzVerify` (the record checker) the same |
| U-04 | `Check` rejects a ServerHello for a group not shared, a retry for a group already shared, a version or suite not offered | Each rejected with a protocol error | In CI: `probe/hello` `TestCheck` and the parser cases (a cookie-only retry accepted; a retry for TLS 1.2 refused) |
| U-05 | P2 against Go's server and lab configurations 1, 4, 12, 13 and 18 | Supported groups exactly as in the expected files | In CI: `probe/codecprobe` `TestP2AgainstGoServer`, `TestP2Rules`. Lab: `p2.supported` in `expected/01, 04, 13, 18`; 12's is characterised from the first lab run |
| U-06 | P4 decision table | Nine table cases; no overlap in 16,807 combinations; four Go servers as expected | In CI: `probe/policy` `TestTable`, `TestExclusive`, `TestGoServers`, `TestConditionsMatchClassify`; `probe/codecprobe` `TestP4AgainstGoServers` |
| U-07 | Drop test against configuration 19, both names, and weekly through the lab host | `split`: SPLIT. `pqdrop`: PQLOST. Unproxied server: no finding | In CI: `lab` `TestStage2Findings`, `freecheck` `TestEndToEndR01` (l16, l17 and l10 through the whole pipeline, confirmed from the second region). Lab: `expected/19.json`. Weekly: the canary's Monday 04:00 UTC run uses R0.1 and holds l10, l16 and l17 to `lab.DropTest` (`freecheck` `TestCanaryDropTest`); its alarm is the canary's |
| U-08 | Record and checker | Hybrid and retry records verify; altered group and ciphertext rejected; only handshake secrets stored | In CI: `probe/record` `TestVerifyRecordedHandshake`, `TestKeyLogKeepsOnlyHandshakeSecrets`, `TestTamperedGroupFails`, the RFC 8439 vectors and a ChaCha20 handshake against OpenSSL; `freecheck` `TestEndToEndR01` (every record of a lab check verified; a record changed after writing fails and raises `RecordCheckFailed`) |
| U-09 | Lab configurations 1 to 31 | All results equal their expected files | Lab, on every probe change and nightly: all 31 pass in CI (runs 48900194179 and 48902180474). Characterised files need C's sign-off before they are frozen; the observed values are in `characterisation.md`. Locally, against real OpenSSL 3.5.5 and 3.6.5 servers and Go servers: 1, 2, 3, 5, 14, 15, 18, 19, 21–26 and 28–31 pass; 4 and 27 need Go 1.27 |
| U-10 | Free check of 500 names behind one address, flag on | Finishes within 15 minutes; at most 9 connections per endpoint, 18 with retries; no rate limit exceeded | In CI (in process): `freecheck` `TestEndToEndR01` (9 per endpoint in the first attempt, at most 17 with retries; `CountConnections`). After deploy: `admin loadtest run -checks 1 -domains 20 -slowest 15m -p95 15m ...` (20 synthetic domains of 25 names), which fails on any limiter peak or connection count over the budget |
| U-11 | Report rendering for each new code and each P4 class | Wording as approved; sample report regenerated and reviewed by M and C | In CI: `report` `TestStage2Wording` (HTML, CSV, JSON and PDF), `web/site` `TestMethodPageFollowsTheFlag`. Sample: `docs/stage2/sample-report.*`. Review by M and C: manual |
| U-12 | Regression panel and the first-use rule | Neither rule blocks; every difference listed | After deploy: `admin panel` (manual steps). Rules in CI: `internal/tools/panel` tests |
| U-13 | V1(b) | At least 990 of 1,000 agree; all disagreements binned; no E2 | After deploy: `admin v1b` and `prober v1b` (manual steps). In CI: `internal/tools/v1b` (sampling, parsing captured `s_client` output, the comparison, bins, Wilson bounds matching `calc.py`, the Radar comparison). Nightly: the harness against an OpenSSL 3.6.5 server |
| U-14 | Storage policy | The prober role reading a record, the renderer reading `results-shadow/`, and a record written without the application key are all denied | In infrastructure: the results bucket policy (`RecordsUnderTheApplicationKey`, `RecordsEncryptedWithKMS`, `RecordsWrittenOnce`) and the prober and worker roles' denies; Checkov clean. After apply: the three attempts in the manual steps |

## Evidence kept for the release record

- The lab run's `lab-observed` artifact for the release commit.
- C's sign-off on each characterised configuration (the pull request that
  sets `status: frozen` and `signed_off`).
- The panel record from `admin panel compare` and the V1(b) and Radar
  reports from `admin v1b compare` and `admin v1b radar`.
- The load test's output and the three denied requests for U-14.
