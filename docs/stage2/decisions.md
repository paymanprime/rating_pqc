# Stage 2 decisions

Where the build differs from the Stage 2 plan (`pqc_rating_stage2_probe_set.tex`),
or settles something the plan left open, and why. Stage 1's decisions
(`docs/stage1/decisions.md`) still hold.

## Corrections to the plan

- **Lab configuration 4: P1a fails; it does not "select SecP384r1MLKEM1024 after a retry".**
  P1a's groups are pinned (X25519MLKEM768, X25519, P-256, P-384), so a
  server configured with SecP384r1MLKEM1024 alone has nothing in common with
  it and ends the handshake with alert 40. The expected file
  (`lab/stage2/expected/04.json`) says so, and P2 is what finds the group
  (with a real-share retry). The configuration still tests what it was meant
  to: a post-quantum-only server that today's browsers cannot reach.
- **Configurations 2 and 5 are client-led, not "prefers the hybrid".** With
  the hybrid and X25519 in one OpenSSL group tuple, the server takes the
  client's first acceptable share. P4's H2 (X25519 listed first, both
  shares) gets X25519, so the class is `client-led`. OpenSSL 3.6.5's
  `s_client` with the same offers agrees. Both files are characterised, so C
  signs them off (manual steps, "Characterisation sign-off").
- **The exit gate is configurations 1 to 31.** The plan already corrects the
  10 December exit test this way. Configurations 32 to 40 are built, have
  expected files marked `gates: r1`, and build in a separate job (nightly and
  on request) that does not gate.
- **Plan configurations 21 to 31 are Stage 1's chain cases.** The appendix
  numbers them in its own order; the harness maps them to the lab matrix:
  21→L1, 22→L2, 23→L3, 24→L13, 25→L5, 26→L6, 27→L15, 28→L7, 29→L9, 30→L8,
  31→L14. L13 (P-256 upper intermediate, class B), L14 (P-256 leaf, class A
  with the LEAF finding) and L15 (an ML-DSA chain, class A) are new cases in
  `lab.Matrix`, so the canary and `TestMatrix` cover them too.

## Probing

- **The probe set is fixed per check when the check is first planned.**
  `free_check.probe_set` is written from `probe_set_r01` once; every group,
  retry and roll-back uses it. A check that started under R0.1 finishes
  under it when the flag is turned off (plan, "Roll-back"), and Stage 1
  checks keep version 1 groups.
- **Retries include P1c.** The plan retries timeouts, resets and refusals
  from the other region. A drop-test or P4 retry carries P1c as well, because
  P4's classes compare against P1c's answer (P1c is "C" in the decision
  table); without it the retry region could not classify.
- **Drop filters are chosen by SNI, not by port.** L16 (the path that loses
  hellos larger than one segment) and L17 (the path that loses hellos
  offering a post-quantum group) are selected by name, so the same code
  serves the CI lab and the internet-facing lab host on 443. A dropped hello
  is closed without an answer, as a middlebox that eats it would.
- **The weekly network drop test is the canary's Monday 04:00 UTC run.** It
  uses the R0.1 probe set whatever the flag says (it is a lab check; nothing
  reaches a requester) and must find nothing on l10, SPLIT on l16 and PQLOST
  on l17 (`lab.DropTest`). After the flag goes on, every canary run checks
  the same.
- **V1(b)'s reference runs seconds after P1a, not "within ten minutes".** The
  harness runs P1a, then `s_client`, from the same probe host, so the
  address and the moment match as closely as possible. It then runs P4 and
  the drop test for TLS 1.3 hosts, for the Radar comparison.
- **V1(b) runs on the probe hosts as a mode of the prober image
  (`prober v1b`).** It needs the probe hosts' addresses, the deny list and the
  limiter, which only the prober has. The image carries a static OpenSSL
  3.6.5 (`scripts/build-openssl-static.sh`, checksum-verified) at
  `/var/run/ko/openssl`; the base image has no libc, so it is fully static.
  It is started by hand with `ecs run-task`; there is no service.

## Records

- **ChaCha20-Poly1305 is implemented in the checker.** Go's standard library
  has it only in `golang.org/x/crypto`, which cannot be fetched from the build
  workspace. The implementation follows RFC 8439 and passes its vectors and a
  handshake against OpenSSL's server with `TLS_CHACHA20_POLY1305_SHA256`.
- **Records use the bucket's default key.** The prober does not name a key:
  the results bucket's default is the application key. The bucket policy
  refuses a record written with another key, without KMS, or without
  `If-None-Match` (so each is written once), whoever writes it.
- **A record is checked by a job queued at ingest.** `record_check` holds one
  row per digest. The checker reads the record, checks the digest, the
  handshake and the claim, and stores `verified`, `failed` or `unsupported`
  (a suite or signature scheme the checker does not implement). Failures and
  records unchecked after an hour each have an alarm.

## Regression panel and release

- **The candidate prober is a second ECS daemon on the same probe hosts.**
  The panel compares production and candidate from the same address, so the
  candidate (`prober-candidate`, 512 MB) runs beside production (768 MB) on
  every probe host, takes groups from its own queue
  (`probe-jobs-candidate.fifo`) and health-checks on 127.0.0.1:9101.
- **The release is staged with `infra/probe/pins.json`.** The plan starts the
  A/B run at the candidate freeze and deploys the new prober a day later, but
  does not say how the candidate runs before it is deployed. The probe
  stack's deploy reads the pins file: `"prober"` holds production at an
  earlier build's digest, and `"prober-candidate"` runs a candidate beside
  it (`"build"` is this build's prober). So Stage 2 merges at the freeze with
  production held on Stage 1's prober and the candidate built from the merge;
  the web, worker and admin services move to Stage 2 with `probe_set_r01`
  off, which runs Stage 1's probes. The Thursday deploy is the pull request
  that empties the pins file. V1(b)'s task uses the candidate's image while
  there is one, since Stage 1's prober has no V1(b) mode. Pinned and
  candidate images pass the same signature check as every other.
- **Panel run IDs start with `00000000-`.** The first-use baseline runs on
  Stage 1's prober, which takes only version 1 groups. Those have no shadow
  flag, so their results land under `results/groups/<region>/<run>/` beside
  requesters' results, where ingest finds no group and ignores them (panel
  group IDs start at 9×10¹²). The admin task may read only keys whose run ID
  has the prefix there; `admin panel id` makes one.
- **The panel's comparison is a command, not a judgement.**
  `admin panel compare` applies both rules and the borderline margin and
  exits 0 (pass), 1 (blocked) or 3 (borderline: run a third time). C still
  explains rule 2's transitions; explained ones are passed in with
  `-explained`, and every A/B difference is listed in the record either way.
- **The method page's R0.1 section is shown only while the flag is on.** The
  page describes what the check does today; it gains the hello table when
  `probe_set_r01` is turned on.
