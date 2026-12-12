# Stage 3 acceptance tests

All seventeen must pass before ratings are shown to design partners (Stage 3
plan, "Acceptance tests" and "Release": the R1b gate, Thursday 28 January
17:00). Someone other than the builder runs each test that is not automatic
and keeps its output as evidence in the release record.

"In CI" means the check runs on every pull request on Go 1.27.5 with
PostgreSQL 17, Poppler and the pinned Typst, none of which may skip
(`PQR_REQUIRE_DATABASE`, `PQR_REQUIRE_POPPLER`, `PQR_REQUIRE_TYPST`). "Lab"
means the lab workflow (`.github/workflows/lab.yml`), now configurations 1
to 40. "After deploy" needs production; the commands are in
`manual-steps.md`.

| ID | Test | Passes when | How, and status |
|---|---|---|---|
| U-01 | Database tenancy matrix: every principal, every table, reads, writes, import, context, audit chain | No leak; every positive count as seeded; tampering detected | In CI: `tenancy` `TestEveryTableIsForcedAndListed` (every `pqr` table has row security enabled and forced, and is in the matrix), `TestReads`, `TestWrites`, `TestSupplierEnsureRevealsNothing`, `TestContextIsTransactionLocal`, `TestAuditChain`, `TestSignIn`, `TestServiceFunctions`. `TestPlantedWeaknessesAreCaught` weakens four policies one at a time and requires the read and write checks to report each |
| U-02 | Route matrix: every route, every role, two seeded tenants | No identifier of the other tenant in any response | In CI: `web/app` `TestRouteMatrix`: every route of the buyer app, the portal and the staff queue, as every principal of both tenants and the supplier, with markers seeded in every table; 13,882 requests on the last run. Planting a grant bypass was caught (172 failures) before it was removed |
| U-03 | Uploads: oversized and wrong-key uploads refused; a conversion task attempting a network connection fails; originals never served | All refused or failed as stated | In CI: `internal/awsapi` `TestPresignPost` (the signed upload form limits the size with `content-length-range` and names the quarantine key), `web/app` `TestEndToEnd` (an upload confirmed under another supplier's key is refused), `convert` `TestPDFLimits`, `TestPageSizes`, `TestImages`, `TestOtherFiles`, `TestLimitMode` (resource limits in the re-exec), `TestNetCheckFailsWhenTheNetworkAnswers`, and the fuzzers. In infrastructure: the quarantine bucket refuses a write without the quarantine key and any read by the application account; the sandbox VPC has no route out and a DNS Firewall that blocks every name but AWS's endpoints. After apply: the `netcheck` task in the sandbox must fail (manual steps) |
| U-04 | End to end on the test tenant: import, campaign, answer, upload, grant, buyer view | Buyer sees exactly what was granted | In CI: `web/app` `TestEndToEnd`. After deploy: the R1a release run on our own test tenant (manual steps, "R1a") |
| U-05 | Planner: 2,000 endpoints, 84 days | At most 24 planned a day; every frequency exact; spacing at least ten minutes | In CI: `monitor/sched` `TestPlanProperties`; `monitor` `TestPlanDay` (the plan written to the database) and `TestV4Rounds` (V4's three rounds a day replace the daily jobs and stay within the cap) |
| U-06 | Dispatch race: 16 workers, 160 hosts | No bucket exceeds burst plus rate times window | In CI: `monitor` `TestBucketRace`, against PostgreSQL |
| U-07 | SSH probe against OpenSSH, scripted servers and fuzzing; lab 32 to 35 | Offers and host keys as the plan's SSH table | In CI: `probe/sshprobe` `TestAgainstOpenSSH` (a real `sshd`), `TestOfferOnly`, `FuzzParseKexInit`; `probe/prober` `TestMonitorSSH`; `internal/tools/labrun` `TestR1SSH`. Lab: configurations 32 to 35 |
| U-08 | Mail probe against Postfix and Go servers; lab 36 and 37 | As the plan's mail table; retry recorded on lab 36 | In CI: `probe/mailprobe` `TestGoServers`, `FuzzReply` (`TestPostfix` runs where a Postfix listens on 127.0.0.1:2525, and skips in CI); `probe/prober` `TestMonitorMail` (STARTTLS, no STARTTLS, a reply injected before the greeting). `FuzzReply` found that a reply code of "-01" parsed as -1; codes must now be three digits, the same on every line. Lab: 37 as specified; 36 (Postfix 3.10's defaults) is characterised and awaits C's sign-off, because it gave X25519 with no retry where the plan expected the hybrid with one (decisions). The retry is recorded against a Go server limited to P-384 (`TestGoServers`) |
| U-09 | DNSKEY lookup against a scripted resolver; fuzzing; lab 38 and 39 | Algorithms, flags and AD bit correct | In CI: `probe/dnskey` `TestLookup`, `FuzzParse`; `probe/prober` `TestMonitorDNSKEYWithoutResolver`. Lab: 38 and 39 |
| U-10 | Identity-provider probe with test keys and off-site key sets; lab 40 | As the plan's probe section | In CI: `probe/oidcprobe` `TestKeySet`, `TestJWKSMustStayOnSite`, `FuzzClassify`; `probe/prober` `TestMonitorIdentityProvider` (a key set behind a test CA, and the redirect guard). Lab: 40 |
| U-11 | Worked example, outside-in, after fixes, 15 March, structural bound, profile coverage | The plan's golden table; every reportable name has a level | In CI: `score` `TestWorkedExample` (37.7, 32.1 to 40.9), `TestOutsideInAndAfterFixes`, `TestStructuralBound`, `TestChromeRule`, `TestProfileCoversEveryName` (all three profiles) |
| U-12 | Property tests on 300 random suppliers; every-replicate zero test; the two planted bugs | Properties hold; both bugs caught | In CI: `score` `TestProperties`, `TestZeroInEveryReplicate`, and `TestPlantedBugsAreCaught`, which re-creates each planted bug and requires the check that caught it to fail |
| U-13 | Exact bits of the worked example on amd64 and arm64 | Identical, and equal to the pinned value | In CI: `score` `TestBitsAcrossMachines` on amd64, under arm64 emulation (the `go` job), and natively on an arm64 runner (the `arm64` job). `ratings` `TestRateAndTriage` recomputes stored ratings from their snapshots bit for bit; `admin ratings recompute` does it in production |
| U-14 | Triage cases and ordering | As the plan's triage table | In CI: `score` `TestTriage` (the plan's cases); `ratings` `TestRateAndTriage` (placement stored with the rating, and the buyer's email on a change of class); `web/app` `TestSortTriage` (class, then priority, then name; every column) and `TestPagesAt500Suppliers` (the list sorted and filtered at scale) |
| U-15 | V2 attribution | High-confidence lower bound at least 95%; each class's a_e set to its lower bound | After deploy: `admin v2 draw`, `sheet`, `score` (manual steps, "V2"). In CI: `internal/tools/validation` `TestV2EndToEnd`, `TestWilsonMatchesThePlan` (the plan's table and the 73/110/142 thresholds), `TestKappaMatchesThePlan` |
| U-16 | V4 stability | ICC at least 0.95; at least 95% of suppliers span less than 2 points; every wider span explained | After deploy: `admin v4 setup` on Tuesday 19 January and `admin v4 analyse` on Thursday 28 (manual steps, "V4"). In CI: `internal/tools/validation` `TestV4EndToEnd`, `TestICC`; `monitor` `TestV4Rounds` |
| U-17 | Triage list against a hand check of ten suppliers per partner | Same class and order, or the difference explained | Manual, Thursday 28 January: C and M (manual steps, "Hand check"). `web/app` `TestPagesAt500Suppliers` checks that the list stays quick at 500 suppliers per buyer |

## Also checked

- **Scale.** `web/app` `TestPagesAt500Suppliers`: four buyers with 500
  suppliers each, eight endpoints apiece and two ratings per supplier. The
  triage list, the supplier list and a supplier page each answer in under
  40 ms locally with row security on (the test allows 500 ms for shared CI
  runners), the list shows exactly the buyer's 500, and the triage query
  plan reads the rating table through its index.
- **Conversion.** `convert` `TestPDF`, `TestService`, `TestParseEvent`;
  `evidence` `TestBank`, `TestParseImport`, `TestDeclaredProtocol` and the
  import and SES fuzzers.
- **Monitoring.** `monitor` `TestDispatch`, `TestIngestAndChangeDetection`
  (a majority of three regions, re-probes, confirmation, re-scoring),
  `TestSummarizeTLS`, `TestSummarizeOthers`, `TestMajority`;
  `internal/appenv` `TestMessageGroups` (FIFO groups and deduplication IDs).

## Evidence kept for the release record

- The CI run of the release commit, with the `arm64` job.
- The lab run's `lab-observed` artifact for the release commit.
- The `netcheck` task's failed run in the sandbox.
- The V2 report from `admin v2 score`, both labellers' sheets and the
  agreed sheet.
- The V4 set and report from `admin v4 setup` and `admin v4 analyse`, with
  the explanations file.
- C's and M's hand check and its comparison with the triage list.
