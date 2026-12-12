# Stage 3 decisions

Where the build differs from the Stage 3 plan
(`pqc_rating_stage3_monitoring_scoring.tex`), or settles something the plan
left open, and why. The decisions for Stages 0, 1 and 2 still hold.

## Tenancy and the database

- **Roles are `pqr_owner`, `pqr_app` and `pqr_grader`, not `owner`, `app`
  and `grader`.** Role names are global to the PostgreSQL cluster, and RDS
  creates roles of its own. A prefix avoids a collision with anything already
  there or added later. They are as the plan describes: `pqr_owner` owns the
  schema and cannot log in; `pqr_app` and `pqr_grader` log in, own nothing,
  and cannot bypass row security. Every table in `pqr` has row security
  enabled and forced; `tenancy` `TestEveryTableIsForcedAndListed` fails on a
  table that is not.
- **One policy per command.** Each table has separate `SELECT`, `INSERT`,
  `UPDATE` and `DELETE` policies rather than `FOR ALL`. A read rule cannot
  then widen a write rule by accident, and the write matrix tests each
  command on its own.
- **Narrow security-definer functions.** Where a principal needs one fact it
  cannot read itself (that a supplier exists, a campaign token's target, the
  tenants a supplier serves, the recipients of a rating email), a function
  owned by `pqr_owner` answers exactly that, with `search_path` fixed,
  `EXECUTE` revoked from `PUBLIC` and granted to `pqr_app` only.
  `supplier_ensure` returns the same answer whether or not the supplier
  existed, as the plan requires.
- **The audit chain hashes time in UTC.** `audit_canonical` formats the
  timestamp `AT TIME ZONE 'UTC'` to the microsecond, so the hash does not
  depend on a session's `TimeZone` and `TestAuditChain` recomputes it on any
  server.
- **The free check also runs as `pqr_app`.** Stages 1 and 2's tables in the
  `public` schema have ordinary grants to `pqr_app` (no row security; no
  tenant data lives there), so web and worker use one login. The migration
  ledger is read-only to it.
- **Role passwords.** OpenTofu generates each role's password as an
  ephemeral value and writes it to Secrets Manager write-only (`db/app`,
  `db/grader`), so it never enters the state file. ECS injects it into the
  `migrate` container, which runs `admin migrate` before web and worker
  start and sets the roles' passwords. Web and worker read only their own.
- **The signer's grading queue is in the web service, at `/staff/`, with its
  own pool as `pqr_grader`.** The plan says the signer's tools connect as
  `grader`; they do, from the web task, which holds that role's password
  only for this pool. The staff routes need single sign-on whose ID token's
  `amr` includes `hwk` (a hardware key), and the address must be on
  `PQR_STAFF_EMAILS`. Unset, the routes are off.
- **Invitations carry no link.** A user added by an owner gets an email
  saying who invited them and to sign in at the sign-in page with their own
  address. A sign-in link is only ever sent to someone who asked for it, so
  a forwarded invitation grants nothing.
- **The planted weakness "a revoked grant still releases" became "draft
  answers are released".** Dropping the revocation test from the answers'
  policy alone is not a hole: the policy's subquery reads `release_grant`
  under that table's own policy, which already hides revoked grants. The
  suite plants a weakness that is one (`TestPlantedWeaknessesAreCaught`).

## Questions, campaigns and evidence

- **The question bank is a draft.** `evidence/bank.json` is version
  `0.9.0-draft`, built from the 5 December plan's crosswalk in paraphrase.
  M reviews and replaces it before R1a (manual steps).
- **Roadmap dates.** The roadmap question (C5) has a "planned for" date,
  2024 to 2045, stored with the answer (`answer.planned_for`). A graded C5
  with a date feeds the triage's roadmap test; without one, it does not.
- **Contradictions are upheld by convention.** A resolved contradiction
  whose resolution starts "claim upheld" no longer marks the claim
  contradicted; any other resolution ("observation stands: ...") keeps it at
  zero. The signer's contradiction screen prompts for one or the other.
- **Import shares the certificate-search budget.** Imports may bring the
  hourly whole-domain search count to half the plan's limit; the other half
  is left to free checks. A full budget snoozes the import to the next hour.
- **Office files are not converted.** The plan moved Word and Excel
  conversion to February. A Word or Excel upload is kept in quarantine and
  the supplier is asked for a PDF.

## Uploads and the sandbox

- **The quarantine key's administrators cannot decrypt.** The application
  account manages the key; its policy lets the web role encrypt (generate a
  data key) and only the sandbox's convert role decrypt. No role in the
  application account can read an original, and the bucket also denies
  reads by the application account.
- **A DNS Firewall, as well as no route out.** With no route to the
  internet, a conversion task could still leak data through DNS queries to
  the VPC resolver. The sandbox VPC's resolver answers AWS service
  endpoint names and blocks everything else. The `netcheck` task fails if a
  DNS lookup or a connection out succeeds.
- **Poppler's page sizes are checked before rendering.** Poppler writes a
  1×1 image and exits 0 when it runs out of memory. The converter reads every
  page's size first, refuses a page over the pixel limit, and checks each
  rendered image's size against it.

## Monitoring

- **Monitoring egress.** Probe hosts may now connect out on 22 (SSH), 25
  (mail) and 1024 to 65535 (endpoints a buyer declared on other ports) as
  well as 443. Every connection still passes the guard on the name and on
  the address connected to. AWS restricts port 25 by default; the request
  to lift it is a manual step. The probe VPCs' resolvers validate DNSSEC, so
  the DNSKEY probe's AD bit means something.
- **A third region, eu-central-1.** Majorities need three regions. The
  release-candidate prober (the panel and V1(b)) still runs only in
  us-east-1 and us-west-2.
- **V4 rounds replace the daily jobs of the same probes.** `admin v4 setup`
  writes three rounds a day for seven days, each the class probe from all
  three regions plus P1b and P1c, numbered in `mon_job.v4_round`. On those
  days the planner skips the endpoint's own P1a, P1b and P1c, which keeps it
  at 15 connections a day plus the weekly probes and the re-probe reserve,
  within the cap of 30. Round jobs are kept 60 days, not 14, for the
  analysis.
- **V2's evidence includes the certificate's names.** Discovery now keeps
  up to twelve names from the newest certificate logged for each host
  (`cert_names`), which the labelling sheet shows. The sheet does not show
  the attribution class or the classifier's reason, so they cannot steer the
  labellers.
- **Two alarms.** `monitor-send-failures-15m` (groups not sent to a
  region's queue for 15 minutes) and `dead-letters-conversion-results` (a
  conversion report the worker could not apply). Each names its runbook.

## Scoring and ratings

- **Two new profiles, and the Chrome rule in all three.** As the plan
  specifies, three profiles ship: `cnsa-aligned`, `nist-transition` and
  `web-pki-2027`, all version 0.9.0. The dated rule for browser-facing
  chains with a P-256 CA key (flagged from 3 December 2026, scored 0 from
  15 March 2027) is in each, because it describes browsers, not a policy
  choice. C confirms the two new profiles' levels before R1b.
- **A rating keeps the date of its latest observation.** The triage list
  shows when each supplier was last observed. Reading that through every
  endpoint's row security for 500 suppliers took half a second, so the
  rating stores it (`rating.observed_at`).
- **V2's a_e values are applied by a code change.** `admin v2 score` reports
  each class's lower bound; setting `evidence.Attribution` to it is a method
  change with a note, reviewed like any other.

## Environments and CI

- **Staging is a workspace of the application stack, in its own account.**
  `tofu workspace select staging` in `infra/app`, with the staging account's
  credentials, builds a smaller copy under `staging.<domain>`: one web and
  one worker task, a single-zone `db.t4g.micro`, no image repositories (it
  pulls production's by digest), and no probe hosts or sandbox of its own.
  Its quarantine bucket names the staging account in the sandbox's place and
  sends it no events, so uploads in staging stay in quarantine. The plan
  moved the
  staging account to February; building it now costs nothing until it is
  applied.
- **The scoring engine is tested on arm64.** The `go` job runs the engine's
  tests under arm64 emulation, and a separate `arm64` job runs the engine,
  scheduler, message and evidence tests natively on an arm64 runner. The
  converter image is built on that runner too.
- **Lab configuration 36 is characterised, not specified.** The plan
  expected Postfix's defaults on OpenSSL 3.5 to negotiate X25519MLKEM768
  after a retry, which is Postfix 3.11's default group list. The lab builds
  Debian trixie's Postfix 3.10, whose defaults gave X25519 with no retry in
  the first run. That is worth knowing about the mail servers buyers'
  suppliers run, so 36 records it, as `awaiting` until C checks it with
  `openssl s_client -starttls smtp` and signs it off. The retry is tested
  against a Go server limited to P-384. The other 39 configurations passed
  as specified on their first run.
- **The lab job is renamed** `lab, configurations 1 to 40`. Configurations
  32 to 40 now gate. The required check for `main` must be updated by name
  (manual steps).
- **Pins.** The converter image is built from a Debian snapshot pinned by
  date and a base image pinned by digest; the weekly `refresh-pins` pull
  request moves both, with the eu-central-1 AMI.
