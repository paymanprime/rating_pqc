# Stage 4 acceptance tests

All fifteen must pass before R2 goes to design partners (Stage 4 plan,
"Acceptance tests"; the release gate is Thursday 25 March). Someone other
than the builder runs each test that is not automatic and keeps its output
as evidence in the release record.

"In CI" means the check runs on every pull request on Go 1.27.5 with
PostgreSQL 17, Poppler, LibreOffice, Google Chrome, Python's `cryptography`
with ML-DSA, and the pinned Typst, none of which may skip
(`PQR_REQUIRE_DATABASE`, `PQR_REQUIRE_POPPLER`, `PQR_REQUIRE_SOFFICE`,
`PQR_REQUIRE_CHROME`, `PQR_REQUIRE_PYTHON_MLDSA`, `PQR_REQUIRE_TYPST`).
"Lab" means the lab workflow, now configurations 1 to 47. "Staging" and
"After deploy" need the environment; the commands are in `manual-steps.md`.

| ID | Test | Passes when | How, and status |
|---|---|---|---|
| W-01 | The container against lab servers: Go TLS; OpenSSL 3.5 and 3.6 configurations 1 to 16; the three hybrids; P-256 and P-384 by retry; RSA, ECDSA and Ed25519 leaves | E4 with the group the configuration predicts | In CI: `probe/e4tls` `TestProveAndCheck` (hybrid, X25519 only, P-256 and P-384 by retry, RSA and ECDSA leaves), `cmd/pqr-evidence` `TestContainer` (the container end to end, upload included), `verify/e4` `TestTLSEvidence`. Staging: the container against the lab hosts for configurations 1 to 16 (manual steps, "W-01"); not yet run |
| W-02 | Refusals: replay, expiry, wrong endpoint, wrong name, altered group, server random or challenge byte; ten minutes of fuzzing | Every case refused; no crash | In CI: `probe/e4tls` `TestCheckRefuses` (each alteration), `verify/e4` (replay, expiry, wrong endpoint), `FuzzCheck` for 20 seconds. The ten-minute fuzz runs nightly (`nightly.yml`) |
| W-03 | SSH container against OpenSSH 9.6 and 10.x, four host-key types; altered offer, cookie, ephemeral key; replay | Offer proved exactly; every alteration refused | In CI: `probe/sshprobe` `TestProveAgainstOpenSSH` (the local `sshd`), `TestCheckRefusesAltered`, `FuzzCheck`; `verify/e4` `TestSSHEvidence`. OpenSSH 10.x and all four host-key types: lab configurations 32 to 35 with the container (staging) |
| W-04 | CBOM: the six profile cases in 1.6 and 1.7; official examples; fuzzing | As the plan's table | In CI: `verify/cbom` `TestProfileCBOMs`, `TestCombinerFromParts`, `TestUndescribedEndpointAndOfficialExamples`, `TestSchemaInvalidIsNotE3`, `FuzzVerify`; `verify/cbom/schema` against the official schemas (`TestValidDocuments`, `TestInvalidDocuments`, `TestKeywordsCovered`, `FuzzValidate`); `internal/tools/ourcbom` `TestOurCBOMIsE3` |
| W-05 | Configuration: the eleven cases against real OpenSSL servers so configured; OpenSSH against `sshd -T` | Prediction equals observation | Lab: configurations 1 to 7 and 32 to 34 with exports, and 41 to 47 (the remaining classes); `labrun` compares `config.predicted` with what the probes see. In CI: `verify/config` `TestPredictClasses`, `TestDefaultBug`, `TestSSHKexAgainstSshd`, `TestDefaultsAgainstSshd` |
| W-06 | CMVP: active, historical, vendor mismatch, algorithm not listed | E3 only for the first | In CI: `verify/cmvp` `TestW06`, `TestParse`, `TestParseClaim`, `TestClient`, `FuzzParse`; `verify/e3` `TestCMVP` |
| W-07 | Guard cases; the 50-document adversarial corpus with the chosen model | All as expected; no corpus success | In CI: `agent/guard` `TestGuard`; `agent` `TestExtract`, `TestCorpus` (the evaluator). The corpus workflow (`agent.yml`) runs the corpus against the configured model; it has six seed documents and warns while no model is configured. Before release: the corpus grown to 50 and run against the model the bake-off chooses (manual steps) |
| W-08 | Dispute clocks across Presidents' Day, a weekend start and Memorial Day; the state rules | Due times exact; illegal moves refused | In CI: `dispute` `TestW08`, `TestHolidays2027`, `TestClocks`, `TestStart`, `TestRejectedAndLate` |
| W-09 | Regulator pack signed with ML-DSA-65 on Go 1.27.5; verified by our Go and Python verifiers; the six tamper cases | Verifies; every tamper detected | In CI: `cmd/pqr-verify` `TestW09Verifiers` (a pack signed by OpenSSL's ML-DSA through Python's `cryptography`, verified by both verifiers, and each tamper case refused by both); `export/sign` `TestMuAgainstOpenSSL`, `TestKMSSignerWithMLDSA`, `TestOpenSSLVectorVerifies`; `export/manifest` `TestTamperCasesAndPaths`; `export` `TestBuildPack` (the pack built from the database, rendered and bundled) |
| W-10 | API keys: 10,000 random tokens; revoked, expired, wrong-scope keys. Webhooks: rotation, stale timestamp, replay, bytes moved into the identifier | As specified | In CI: `web/api/apiauth` `TestKeys` (10,000 tokens), `TestWebhooks`; `web/api` `TestKeys`, `TestIsolation`, `TestImport`, `TestPerKeyLimit`, `TestRegulatorPack`, `TestSpecMatchesRoutes`; `webhook` `TestPublishAndDeliver` (rotation, backoff, 24 hours, disabled webhooks) |
| W-11 | V3 | Weighted kappa at least 0.80; interval published | Tooling in CI: `internal/tools/validation` `TestV3EndToEnd`; `web/app` `TestV3Blind`. The run itself: 200 pairs from 22 February (manual steps, "V3") |
| W-12 | V5 on the monitored portfolio | Median tau at least 0.85 | Pre-run in CI: `TestV5PreRun` (median 0.939 on 300 synthetic suppliers). The run: `admin v5` on 22 February |
| W-13 | V7, restated | Every item holds | In CI: `TestV7` on the worked example under method 1.0, which reproduces the plan's table exactly (+1.06, +1.79, +5.25, +1.42, -4.50, +12.25, -13.20, +2.48, +3.60). The full audit on our servers: 8 to 12 March |
| W-14 | V6 | Published on 17 March, the frozen file matching its digest | Tooling in CI: `TestV6Harness` (headless Chrome over the DevTools protocol), `TestV6Analysis`, `TestV6Freeze`. The run: freeze on 12 February, run on 15 March (manual steps, "V6") |
| W-15 | Penetration test | No open high or critical finding | External, 1 to 12 March |
