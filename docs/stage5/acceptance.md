# Stage 5 acceptance tests

All eleven must pass before the release on Thursday 30 September 2027
(Stage 5 plan, "Acceptance tests"). Someone other than the builder runs each
test that is not automatic and keeps its output as evidence in the release
record and, for X-06, X-10 and X-11, in the compliance platform.

"In CI" means the check runs on every pull request (`go.yml`), on Go 1.27.5,
with the earlier stages' required tools and, from Stage 5, BIND for the
DNSSEC lab (`PQR_REQUIRE_DNSLAB`). "Residency job" is `go.yml`'s job
"residency, two regions": two PostgreSQL 16 clusters with logical
replication standing in for the US and EU stacks (`PQR_REQUIRE_RESIDENCY`,
`PQR_REQUIRE_DRILL`). "Standing" is `standing.yml`: weekly in stable Chrome,
nightly for the method 1.1 fixtures. "Staging" and "Production" need the
environment; the commands are in `manual-steps.md`.

| ID | Requirement | Test | Passes when | How, and status |
|---|---|---|---|---|
| X-01 | M-1 | Method 0.9 and 1.0 golden tests; every stored rating recomputed under its own method version | Bit for bit | In CI: `score` `TestWorkedExample` and `TestBitsAcrossMachines` (method 0.9, the exact bits), `TestMethod10AgainstV7` (1.0, the plan's table to the hundredth); `ratings` `TestMethod11Snapshot` (one snapshot under 1.0 and 1.1: 1.0 reports the new assets as unscored and does not use them). Staging and production: `admin ratings recompute -since 8760h` exits 0 (manual steps, "X-01") |
| X-02 | M-1 | Method 1.1 engine tests; monotonicity in asset level | All pass | In CI: `score` `TestWorkedExample11` (38.00 [32.36, 41.26], band E, as the plan's worked example), `TestMethod11Assets`, `TestMethod11MTC`, `TestMethod11Monotone`, `TestMethod11NoAssetsNoDraws`, `TestNISTProfileCoversEveryName`; `probe/dnskey` `TestAsset`, `TestProfileKey`, and `TestAgainstBIND` (zones signed by BIND with each algorithm, read through a validating resolver) |
| X-03 | M-2 | Every signed supplier in the 30 April snapshot scored with and without its zone | No current algorithm lowers a score | In CI: `internal/tools/validation` `TestBacktest11` (the zone check on the synthetic portfolio, and the rejected alternative shown to fail it). Production: `admin backtest -as-of 2027-04-30 -b 5000 ...` on 3 May exits 0; its report shows no zone lowered under 1.1 |
| X-04 | M-3 | The notice list from the back-test equals the suppliers whose band changes or whose score moves more than one point | Equal; letters sent 1 June | In CI: `TestBacktest11` (the list against a direct computation), `ratings` `TestMethodNotices`, `TestMethodSchedule`. Production: `admin backtest ... -notices ...`, then `admin method11 notify -in ...` on 1 June |
| X-05 | M-4 | MTC detector against at least two Phase 2 test endpoints and the Go server | MTC found where offered; nothing where not | In CI: `probe/mtc` `TestAgainstGoServer`, `TestDetect`, `TestClassify`, `FuzzAvailable`, `FuzzClassify`; `probe/prober` `TestMonitorMTC`. Standing (nightly): `TestLive` against the endpoints in the repository variables `PQR_MTC_OFFER` and `PQR_MTC_NONE`, with the code point in `PQR_MTC`. Waiting for the code point and public test endpoints (decisions, "MTC") |
| X-06 | S-1 | Control matrix checker; evidence freshness on 31 July | No gap; nothing stale | In CI: `compliance/controls` `TestMatrix` (39 controls cover all 38 criteria, each with an owner and evidence), `TestStale`. 31 July: `admin controls stale -as-of 2027-07-31 -evidence export.json` on the compliance platform's export lists nothing |
| X-07 | E-1 | The residency tests on staging; the guard on every migration | All pass | Residency job: `residency` `TestReplication` (every case of the plan's table, including the 10,000-row batch and the replication role), `TestGuard` (each violation caught, then clean), `TestSharing`; `internal/tools/tenants` `TestMove`, `TestMoveCoversEveryTable`. Every migration: the migrate step runs `residency check` and fails the deploy on a violation, and the deploy runs it again ("Residency guard"); the worker runs it hourly (`ResidencyViolations`, alarm `residency-violation`). Staging: the same cases between `staging` and `staging-eu` (manual steps, "X-07") |
| X-08 | E-2 | Portal and API requests for an EU tenant sent to the US stack, and the reverse | Redirect or 421; never served | In CI: `web/app` `TestRegionRedirect`, `web/api` `TestRegionRouting`, `region` `TestKeyRegion`. Staging: the requests by hand (manual steps, "X-08") |
| X-09 | I-1 | The connector tests; pilot instance: vendor count equals the platform's own count | All pass; counts equal | In CI: `connector` `TestVendorsPaging` (every visible vendor of 250 read through pages that access controls shorten: 243, where a client stopping at the first short page reads 97), `TestSync` (38 written, 1 parked, waits of 2 s and 1 s), `TestPacing`, `TestQuerySafety`, `TestMatch`, `TestActions`, `TestClientCredentials`, `TestSeal`, `TestJobs` (57 of 60 read through a stop; 43 matched; 14 for review; 38 written; 39 issues; a second run writes nothing); `web/app` `TestConnectorSettings`. Pilot, from 3 September: the settings page's "read" equals the instance's `X-Total-Count` for the vendor query (manual steps, "X-09") |
| X-10 | O-1 | Production restore drill to a named point, both regions | Checksums equal; within 8 hours | Rehearsal in the residency job: `internal/tools/drill` `TestRehearsal` (300,000 rows; base backup, archived WAL, a dropped table after the point; recovery to the point; every table equal; the late row absent). In CI: `TestChecksums`, `TestCompare`, `TestSmoke`. Production: US on 16 June, EU in September, `docs/runbooks/restore-drill.md` |
| X-11 | O-2 | Double-grading sample rate and weekly agreement | 9 to 11%; kappa at least 0.80 on rubric and grade | In CI: `grading` `TestSelected` (10.05% of 20,000 grades), `TestReview`, `TestKappaDependsOnScale`, `TestWeeklyReview`; `web/app` `TestAnalystAndDoubleGrading`. Weekly: the worker's Monday review, mailed to `PQR_GRADING_ALERTS`; at release, `admin grading check -since 2027-07-01 -analysts ...` and the pooled agreement |

Further checks outside the eleven, also in CI or standing:

- The DNSSEC, SAML and identity-provider readers: `probe/dnskey`,
  `probe/samlmeta` (`TestOnDomains`: metadata only on the supplier's own
  domains), `probe/idpfind`, with fuzz targets.
- The weekly dated-rule check: `internal/tools/validation` `TestDated` in
  CI with Chrome, and `admin v6 dated` in `standing.yml` against
  `dated_expect.json`.
- The EU stack's model: `agent` `TestBedrockModel`; `internal/awsapi`
  `TestOtherRegions` (S3, KMS and Secrets Manager in another region).
- Disclosure: `web/site` `TestSecurityTxt`, `TestSecurityTxtExpiry`.
