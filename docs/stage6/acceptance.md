# Stage 6 acceptance tests

All eleven must pass by the exit on Friday 31 March 2028 (Stage 6 plan,
"Exit and acceptance tests"). Someone other than the builder runs each test
that is not automatic and keeps its output as evidence in the release record
and, for X-07, X-08 and X-10, in the compliance platform.

"In CI" means the check runs on every pull request (`go.yml`), on Go 1.27.5,
with the race detector, PostgreSQL 16 and the earlier stages' tools; the
`go1.27`-tagged tests (ML-DSA) run there only. "Staging" and "Production"
need the environment; the commands are in `manual-steps.md`.

| ID | Requirement | Test | Passes when | How, and status |
|---|---|---|---|---|
| X-01 | T-1 | The profile tests; both published profiles; the preview of an identical copy | As tabled; tau = 1 and no change for the copy | In CI: `profileadmin` `TestOurProfilesPass` (both published profiles pass the rules and the upgrade check), `TestCustomProfiles` (the plan's table, upgrade counts 0, 2, 1, 1, 0, 1, 1, 0, 0), `TestPreview` (tau 0.862, mean -0.16, one band change; an identical copy tau 1, nothing moves); `ratings` `TestCustomProfiles` (activation only after a second owner and a preview; ratings labelled with the custom profile's name and hash; a tenant cannot use another's); `web/app` `TestProfileScreens`; tenancy suite (`tenancy/stage6_test.go`) |
| X-02 | T-2 | Reconciler tests; Okta and Entra test tenants through the broker: create, move between groups, suspend, delete a group, delete the directory | Roles as mapped within 5 minutes; removals end sessions and personal keys | In CI: `dirsync` `TestInitialSyncAndShuffles` (500 users: 5 owners, 45 analysts, 450 viewers, the same shuffled and doubled), `TestLifecycle`, `TestDeletedGroupsStayDeleted`, `TestParseEvent`, `FuzzParseEvent`; `TestDirectorySync` (the Events API faked as WorkOS documents it: initial sync in two pages, a replayed cursor writes nothing, a suspension ends two sessions and the personal key and keeps the service key, a late re-add loses to a removal, 44 viewers losing their only group pauses removals until an owner applies them, a deleted directory removes everyone it provisioned); `TestCompare` (lost events repaired; differences two nights running counted); `TestSignInWithDirectory`; `TestMappings` (staff roles refused by the screen, the reconciler and the database; an owner mapping needs a second owner); `web/app` `TestDirectoryScreens`, `TestServiceKeys`. Staging: the Okta and Entra test tenants (manual steps, "X-02") |
| X-03 | T-3 | Concurrent-writer chain test; the database export verified by the Go verifier; the tamper cases | Chains whole; every tamper case rejected except the documented one | In CI: `auditchain` `TestChain` (eight writers, 1,289 records; the export verifies with the Go verifier; an owner's rewrite from record 50 is caught at the checkpoint), `TestMoveImportAndPurge`, `TestDeliver`; `auditlog` `TestTamper` (eleven cases rejected; a tail cut after the last checkpoint is the documented exception: accepted, with the unsigned records counted), `TestCanonicalFieldsCannotShift`, `TestCheckpointMessage`, `FuzzParse`; `cmd/pqr-audit-verify` `TestRun`; `cmd/packsigner` `TestHandleCheckpoint`; `export/sign` `TestAuditCheckpointContext` (ML-DSA under the audit context; go1.27); `tenancy` `TestAuditChain`; `web/app` `TestEndToEnd` (the owner's download verifies) |
| X-04 | D-1 | Data API access tests, including the exhaustive grant test | Every view exactly as granted | In CI: `platform` `TestAccess` (the plan's table: a platform sees one supplier's three graded items and another's one on the licensed document, not a draft, the other document or a third supplier's; public and declared endpoints only; no buyer attribution, list, answer, rating, passage or usage; its own grants only; nothing with no platform set or for a disabled platform; no writes; revocation applies on the next query), `TestEveryGrant` (4,096 combinations, 8,192 views, none wrong), `TestRegistration`; `web/data` `TestDataAPI` (each endpoint, paging, the feeds, documents only under a grant that names them), `TestSpecMatchesRoutes`; `web/app` `TestPlatformLicences`; tenancy suite |
| X-05 | D-2 | Metering with retries and concurrent batch cuts; a resend after a crash; February reconciliation against Stripe | Each request once; totals equal | In CI: `platform` `TestMetering` (four callers, 2,100 requests of which 100 retries, batches cut every 50 ms: 2,000 counted, every row in one batch; a send that crashed after the meter took it is resent and refused as a duplicate; the month reconciles; a resend after 25 hours is found), `TestKeys`; `web/data` `TestMeteredOnce`. Production: `admin meter reconcile -month 2028-02` on 2 March exits 0 |
| X-06 | O-1 | Offline tests; the beta customer's first upload | All as tabled; upload accepted | In CI: `offline` `TestBundle` (five endpoints, two attempts each: hybrid, X25519 with an RSA leaf, P-384, a server switched to X25519 recorded at X25519, an unreachable one), `TestSupplierRunGradesE3`, `TestUploadRefuses` (every refusal of the plan's table), `TestService` (signed by the worker, accepted at E4 against the database; refused uploads spend nothing; a second upload refused; a supplier's run E3 and not counted; a lapsed batch; the Enterprise feature required), `FuzzUpload`; `cmd/pqr-onprem` `TestBundle`; `web/app` `TestOnPremScreens`. Production: the beta customer's first upload |
| X-07 | S-1 | Coverage checker on the window's evidence, 3 January | No findings, or each explained to the auditor before fieldwork | In CI: `compliance/controls` `TestTypeIIPlanIsClean` (the planned calendar: populations of 122, 17, 1, 1 and 1, no findings), `TestTypeIIFindsHoles` (the eight planted faults found, nothing else), `TestLoadExports`, `TestMatrix`. Weekly from 1 September and on 3 January: `admin controls period -from 2027-09-01 -to 2027-12-31 ...` on the compliance platform's export |
| X-08 | R-1 | Restore drills 3 and 4, both regions | Checksums equal; within 8 hours | The Stage 5 drill (`internal/tools/drill`, rehearsed in CI); its schemas now include `audit`. Production: 15 December and 15 March, `docs/runbooks/restore-drill.md` |
| X-09 | R-1 | Penetration-test retest | No critical or high open | Manual: 14 February to 3 March, retest 13 to 24 March (manual steps, "Penetration test") |
| X-10 | A-1 | Enterprise availability, January to March | 99.9% each month | Production: the month's average of `HealthCheckPercentageHealthy` for each front (`docs/runbooks/availability.md`). In CI: `web/site` `TestDeepHealth` |
| X-11 | G-1 | Freshness at 4,000 suppliers | 99.5% of endpoints observed within 26 hours | In CI: `monitor` `TestFreshness`. Production: `ObservedWithin26hPercent` at or above 99.5 with `SuppliersMonitored` about 4,000 (alarm `freshness-below-99-5`) |

Further checks, also in CI:

- The route matrix (`web/app` `TestRouteMatrix`) covers every new screen
  for every principal and seeded identifier: no other tenant's, supplier's
  or platform's data shows, and no other party's rows change.
- `internal/tools/tenants` `TestMoveCoversEveryTable` and `TestMove` cover
  the directory, the audit destination and the on-premises batches.
- The tenancy suite's reads and writes cover the 17 new tables.
- `probe/tlsconfig` `TestEveryBinaryPins` covers `cmd/pqr-onprem`,
  `cmd/pqr-audit-verify` and the `offline` tests.
- The fuzz lists (`go.yml` 20 seconds, `nightly.yml` ten minutes) include
  `auditlog` `FuzzParse`, `dirsync` `FuzzParseEvent` and `offline`
  `FuzzUpload`, the parsers the second penetration test will attack.
