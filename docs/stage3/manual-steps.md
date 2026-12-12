# Stage 3: what people must do

In order, against the plan's dates (Stage 3 plan, "Release" and "Day by
day"). The steps for Stages 0, 1 and 2 come first. Admin commands run as
one-off tasks in the application account, as in Stage 2:

```sh
scripts/run-task.sh admin tenant list
```

File arguments take a local path, `-`, or `s3:results-shadow/admin/...` in
the results bucket (`pqr-results-<app account>`); copy files in and out with
`aws s3 cp` and the application account's credentials.

## Before the first Stage 3 apply

1. **Port 25.** AWS blocks outbound port 25 from EC2 by default. P asks AWS
   to lift it for the probe account in us-east-1, us-west-2 and
   eu-central-1 (the "Request to remove email sending limitations" form),
   naming the scanner's reverse DNS and the probing notice. Until it is
   lifted, the mail probe cannot reach any mail server.
2. **The two new accounts.** Apply `infra/org`: it creates the sandbox and
   staging accounts and the `sandbox-isolation` policy. Copy their IDs into
   `accounts.sandbox` and `accounts.staging` in `infra/config.json`, replacing
   `444444444444` and `555555555555`, then apply `infra/bootstrap` again (it
   creates the CI roles there) and `infra/security`.
3. **Single sign-on for the signer.** C creates an OpenID Connect client in
   the company's identity provider for `https://<domain>/staff/callback`,
   with security-key sign-in required (the ID token's `amr` must include
   `hwk`). Put the issuer and client ID in `staff_sso` in
   `infra/config.json`, with the signer's address in `emails`.
4. **The required lab check.** In the repository's branch protection for
   `main`, replace the required check `lab, configurations 1 to 31` with
   `lab, configurations 1 to 40`.

## The first Stage 3 apply

1. Merge. The deploy applies staging, then the sandbox, then production's
   app stack, then the probe stack (eu-central-1 is new). The `migrate`
   container creates `pqr_app` and `pqr_grader`, sets their passwords from
   `db/pqr_app` and `db/pqr_grader`, and web and worker then connect as
   `pqr_app`. Check: `scripts/run-task.sh admin status` succeeds, and the
   next canary passes.
2. **The staff client secret.** After the app stack's apply:
   ```sh
   aws secretsmanager put-secret-value --secret-id staff-sso-client-secret --secret-string file://staff-secret.txt
   shred -u staff-secret.txt
   ```
   Then force a new deployment of the web service. Check: C signs in at
   `/staff/` with the security key and sees the empty grading queue.
3. **The sandbox.** Once the sandbox stack has applied, run its network
   check (U-03) with the sandbox account's credentials. The stack prints the
   command:
   ```sh
   cd infra/sandbox && eval "$(tofu output -raw netcheck)"
   ```
   The `convert-netcheck` task must exit 0, which means both its DNS lookup
   and its connection out failed. Keep its log (`/pqr/convert`) as evidence.
   Then set `sandbox_applied` to `true` in `infra/config.json` and merge: the
   app stack then sends the quarantine bucket's events to the sandbox.
4. **Staging.** After the staging workspace's first apply, create its
   application secrets as in Stage 1 (`admin keys`, with the staging
   account's credentials), copy the staging zone's name servers
   (`tofu output product_zone_name_servers` in the staging workspace) into
   `staging_zone_name_servers` in `infra/config.json`, and merge: production
   then delegates `staging.<domain>`.

## Before R1a (Friday 15 January)

1. **The question bank.** M reviews `evidence/bank.json`, which the build
   drafted from the 5 December plan's crosswalk (`0.9.0-draft`), replaces
   the paraphrases with the approved wording, sets `version` to `0.9.0`, and
   merges by Wednesday 13 January.
2. **Tenants.** For our own test tenant and each design partner:
   ```sh
   scripts/run-task.sh admin tenant create -name "Alpha Bank" -owner ciso@alpha.example -profile cnsa-aligned -by M -reason "design partner"
   ```
   Every flag starts off. The output gives the tenant ID.

## R1a, Friday 15 January

1. 09:00, go/no-go (C, P, M): the release build's CI run is green
   (tenancy, routes, sign-in and upload tests).
2. 10:00: switch on `import` and `campaigns` for the test tenant:
   ```sh
   scripts/run-task.sh admin tenant flag -tenant ID -flag import -on -by C -reason "R1a test tenant"
   ```
   C imports suppliers, sends a campaign to the test supplier, answers it as
   the supplier, uploads a PDF, and grants release. The buyer view shows
   exactly what was granted (U-04).
3. 14:00: the same flags for the five partners. M walks each through
   import.
4. Monday 18: partners prepare campaigns, scheduled to send at 09:00 in
   each recipient's time zone on Tuesday 19.

## Monitoring and R1a.1

1. **Tuesday 19 January: V4 set-up.** Switch on `monitoring` for the partner
   whose suppliers V4 uses, then choose the set and write its rounds
   (21 rounds from Thursday 21 00:00 UTC):
   ```sh
   scripts/run-task.sh admin tenant flag -tenant ID -flag monitoring -on -by C -reason "V4"
   scripts/run-task.sh admin v4 setup -run v4-jan -tenant ID -start 2027-01-21T00:00:00Z \
     -out s3:results-shadow/admin/v4/v4-jan.json
   ```
   It reports the suppliers, endpoints and jobs written; the plan wants about
   50 suppliers and 300 endpoints (`-endpoints`, `-suppliers`). Run with
   `-dry-run` first to see the choice without writing jobs.
2. **Wednesday 20 January:** `monitoring` on for the other partners.
3. **Friday 22 January, R1a.1:** reminders are already running (days 7 and
   14); the release-grant screen, staff sign-on, conversion and audit export
   ship with the release. Check one PDF upload end to end on the test
   tenant: it is converted, and its pages show in C's grading queue.

## V2 (Friday 22 to Wednesday 27 January)

1. Draw the sample from the partners' suppliers (150 high, 100 medium, 50
   low confidence), and write one sheet per labeller:
   ```sh
   scripts/run-task.sh admin v2 draw -run v2-jan -tenants ID1,ID2,ID3,ID4,ID5 -out s3:results-shadow/admin/v2/sample.json
   scripts/run-task.sh admin v2 sheet -sample s3:results-shadow/admin/v2/sample.json -labeller C -out s3:results-shadow/admin/v2/sheet-C.html
   scripts/run-task.sh admin v2 sheet -sample s3:results-shadow/admin/v2/sample.json -labeller M -out s3:results-shadow/admin/v2/sheet-M.html
   ```
   A class with fewer attributions than wanted is reported; take what there
   is and note it. `-format csv` gives a spreadsheet instead of the page.
2. C and M each label their own sheet without seeing the other's. The page
   keeps the labels in the browser and downloads them as CSV. Upload both
   to `results-shadow/admin/v2/`.
3. Score:
   ```sh
   scripts/run-task.sh admin v2 score -sample s3:results-shadow/admin/v2/sample.json \
     -a s3:results-shadow/admin/v2/labels-C.csv -b s3:results-shadow/admin/v2/labels-M.csv -out s3:results-shadow/admin/v2/report.md
   ```
   With disagreements it exits 1 and lists them. On Wednesday 27, C and M
   settle each and write `agreed.csv` (`id,label,note`, a note on every
   row), then run `score` again with `-agreed`. Exit 0 is a pass.
4. Set each class's a_e in `evidence.Attribution` to the report's value, in
   a pull request with a method note.

## Lab configuration 36 (by Thursday 28 January)

C checks configuration 36 (Postfix 3.10's defaults) independently, with
OpenSSL's own client offering the hybrid first:
```sh
docker compose -f lab/stage2/compose.yaml up -d --build lab36
docker compose -f lab/stage2/compose.yaml exec lab36 \
  openssl s_client -starttls smtp -connect localhost:25 -groups X25519MLKEM768:X25519 -brief </dev/null
```
If the negotiated group agrees with the lab run's (X25519, no retry),
C writes `smtp.group` and `smtp.hrr` into `lab/stage2/expected/36.json`,
sets `status` to `frozen` with `signed_off` (initials and date), and merges.

## R1b (Thursday 28 and Friday 29 January)

1. **V4 analysis, Thursday 28** (the last round ends at 00:00 UTC):
   ```sh
   scripts/run-task.sh admin v4 analyse -set s3:results-shadow/admin/v4/v4-jan.json -out s3:results-shadow/admin/v4/report.md
   ```
   For each supplier whose scores span 2 points or more, the report lists
   the endpoints whose class changed. C writes the explanations to
   `explained.csv` (`supplier,explanation`) and runs `analyse` again with
   `-explained`. Exit 0 is a pass.
2. **Hand check, Thursday 28** (U-17): C and M each pick ten suppliers per
   partner, place them in triage classes and order by hand from the
   supplier pages, and compare with the triage list. Every difference is
   explained or fixed.
3. **The gate, Thursday 28 17:00:** CI green on the release commit
   (including `arm64`), the lab job green, V2 and V4 passed or every failure
   accepted by the go/no-go group, and the hand check done.
4. **Friday 29, 09:00:** go/no-go. **10:00:** switch on `ratings` for each
   partner.

## Roll-back

Each feature has a per-tenant flag. Turning off `ratings` hides scores and
triage and leaves monitoring and campaigns running. Schema changes are
expand-only within the stage, so the previous build runs on the current
schema. A rating is never deleted: `admin ratings recompute -since 24h`
checks that every stored rating reproduces from its snapshot.
