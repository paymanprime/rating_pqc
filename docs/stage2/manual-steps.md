# Stage 2: what people must do

In order, against the plan's dates (Stage 2 plan, "Release" and "Day by
day"). Stage 0's and Stage 1's steps come first.

Admin commands run as one-off tasks, with credentials for the right account:

```sh
scripts/run-task.sh admin panel id                         # application account
scripts/run-task.sh v1b us-east-1 -run ID -phase first     # probe account
```

The script waits for the task and exits with its code; the output is in the
task's log (`/pqr/admin` or `/pqr/prober-candidate`). File arguments take
`s3:results-shadow/admin/...` (the results bucket; nothing a report reads),
an `https://` URL to download, or `data:...` with the content inline
(`internal/tools/files`).

## Before the first Stage 2 apply

1. **Radar token.** M creates a Cloudflare user API token with Radar read
   permission and nothing else. After the app stack's apply creates the
   secret, M stores it:
   ```sh
   aws secretsmanager put-secret-value --secret-id radar-api-token --secret-string file://radar-token.txt
   shred -u radar-token.txt
   ```
   Only the admin task can read it (`PQR_RADAR_SECRET_ID`).
2. **Pins for the merge.** Before Stage 2 merges, P writes production's
   current prober image (by digest, from the last deploy's plan) into
   `infra/probe/pins.json`:
   ```json
   {"prober": "<registry>/prober@sha256:<digest>"}
   ```
   With that in the merge, the deploy moves web, worker, admin and the lab
   host to Stage 2 and keeps Stage 1's prober. `probe_set_r01` is created
   off by migration 0003, so free checks still run Stage 1's three probes.
   Check after the deploy: `scripts/run-task.sh admin flag list` shows
   `probe_set_r01 false`, and the next canary passes.

3. **Required check.** An owner of the repository adds
   `lab, configurations 1 to 31` to the required checks for `main` (it runs
   on every pull request, and builds the lab only when the change touches
   what the lab tests).

## Characterisation sign-off (C; by Gate 1, Wed 6 Jan 17:00)

Configurations whose answer comes from observation are `kind: C`. Their
files say `status: awaiting` until C signs them off; `characterise` lists the
fields still to fill. For each (2, 5, 6, 8, 10, 12's P2 groups, 16, 17;
the first CI values are in `characterisation.md`):

1. Take the observed values from the lab job's log (the `observed` lines under
   each awaiting configuration) or its `lab-observed` artifact
   (`observed.json`, one entry per configuration and target).
2. Check them with an independent client, OpenSSL 3.6 `s_client`, from the
   lab runner (`docker compose -f lab/stage2/compose.yaml run --rm runner sh`
   after `up`, or a probe host). With P4's offers:
   ```sh
   o="openssl s_client -connect labNN:443 -servername lab.test -tls1_3 -brief"
   $o -groups '*X25519MLKEM768:*X25519' </dev/null   # H1: hybrid first, both shares
   $o -groups '*X25519:*X25519MLKEM768' </dev/null   # H2: X25519 first, both shares
   $o -groups 'X25519MLKEM768:*X25519' </dev/null    # H3: hybrid listed, X25519 share only
   ```
   `Negotiated TLS1.3 group` must match each answer the codec recorded, and a
   retry must show as a second ClientHello with `-msg`. For P2's groups,
   `-groups G` for each group G in the expected file.
3. Write the values into `expect`, set `status: frozen` and
   `signed_off: "C, <date>"`, and say in `basis` what was checked. Open a
   pull request; the lab job must pass on it.

After this, a change to a frozen file needs a written reason in its pull
request. The file is never regenerated.

## The regression panel

### Build the panel (late December; M reviews the list)

```sh
scripts/run-task.sh admin panel id                         # note it: SCREEN
scripts/run-task.sh admin panel candidates -tranco https://tranco-list.eu/top-1m.csv.zip \
  -seed 20261229 -out s3:results-shadow/admin/panel/candidates.json
scripts/run-task.sh admin panel run -hosts s3:results-shadow/admin/panel/candidates.json \
  -runs SCREEN:production:v1 -region us-east-1 -spread 12h
scripts/run-task.sh admin panel collect -run SCREEN -v1 -region us-east-1 \
  -out s3:results-shadow/admin/panel/screen.json
scripts/run-task.sh admin panel build -candidates s3:results-shadow/admin/panel/candidates.json \
  -screen s3:results-shadow/admin/panel/screen.json -seed 20261229 \
  -out s3:results-shadow/admin/panel/panel.json
```

The log of `candidates` records the Tranco download's SHA-256 and how many
requested domains it left out; keep both, with the seed, in the release
record. `run` and `candidates` both leave out every domain anyone has asked
us to check. M reviews `panel.json` (500 hosts: the top 300 TLS 1.3 hosts,
50 per stratum). It is frozen for a quarter; `run` lists hosts it skips so
they can be replaced from their stratum.

### A/A (Mon 4 Jan)

```sh
scripts/run-task.sh admin panel id                         # AA1
scripts/run-task.sh admin panel id                         # AA2
scripts/run-task.sh admin panel run -hosts s3:results-shadow/admin/panel/panel.json \
  -runs AA1:production:v1,AA2:production:v1 -region us-east-1 -spread 24h
```

### Candidate freeze and A/B (Wed 6 Jan 09:00)

1. P sets the pins to run this build's prober as the candidate and merges:
   ```json
   {"prober": "<Stage 1 prober digest>", "prober-candidate": "build"}
   ```
   The deploy starts `prober-candidate` on every probe host. Any later merge
   rebuilds the candidate, so a fix that changes probe logic restarts the A/B
   run (the plan's rule).
2. Start the A/B run: production twice more is not needed; production once
   and the candidate twice, interleaved:
   ```sh
   scripts/run-task.sh admin panel run -hosts s3:results-shadow/admin/panel/panel.json \
     -runs A:production:v1,B:candidate:r0.1,C2:candidate:r0.1 -region us-east-1 -spread 24h
   ```
3. After 24 hours, collect each run (`AA1`, `AA2`, `A` with `-v1`; `B`, `C2`
   without) to `s3:results-shadow/admin/panel/<ID>.json`, then:
   ```sh
   scripts/run-task.sh admin panel compare -first-use \
     -aa1 s3:results-shadow/admin/panel/AA1.json -aa2 s3:results-shadow/admin/panel/AA2.json \
     -a s3:results-shadow/admin/panel/A.json -b s3:results-shadow/admin/panel/B.json \
     -c2 s3:results-shadow/admin/panel/C2.json -title "R0.1 panel" \
     -out s3:results-shadow/admin/panel/record.md
   ```
   Exit 0 passes, 1 blocks, 3 is borderline (a third run decides by
   majority). If rule 2 names a transition C can explain from the change log
   or the A/A run, pass the explanations and run `compare` again:
   `-explained 'data:[{"Field":"p4","From":"...","To":"...","Explanation":"..."}]'`.
   Every A/B difference is listed in the record either way; copy it into the
   release record.

## V1(b) (Wed 6 Jan, with the candidate running)

```sh
scripts/run-task.sh admin panel id                         # any UUID will do: V1B
scripts/run-task.sh admin v1b sample -tranco https://tranco-list.eu/top-1m.csv.zip \
  -exclude s3:results-shadow/admin/panel/panel.json -run V1B -seed 20270106
scripts/run-task.sh v1b us-east-1 -run V1B -phase first   # probe account; a few hours
scripts/run-task.sh admin v1b rerun -run V1B -regions us-east-1
scripts/run-task.sh v1b us-east-1 -run V1B -phase rerun
scripts/run-task.sh v1b us-west-2 -run V1B -phase rerun
scripts/run-task.sh admin v1b compare -run V1B -regions us-east-1,us-west-2 \
  -out s3:results-shadow/admin/v1b/V1B.md
```

C diagnoses each persisting disagreement from packet captures on a probe
host and bins it (E1 inconsistent server, E2 our bug, E3 reference-tool bug,
E4 offers differ), then runs `compare` again with
`-bins 'data:[{"host":"...","bin":"E1","note":"..."}]'`. It passes with at
least 990 of the first 1,000 TLS 1.3 hosts agreeing, every disagreement
binned and none E2. E2 blocks the release until fixed and re-run; E4 means
fix the harness and re-run.

The Radar cross-check (reported, not gated; spread over a day):

```sh
scripts/run-task.sh admin v1b radar -run V1B -regions us-east-1 -n 200 -seed 20270107 \
  -out s3:results-shadow/admin/v1b/V1B-radar.md
```

An unexplained disagreement on the split-hello flag is investigated before
release.

## Release

| When | Who | What |
|---|---|---|
| Wed 6 Jan 17:00, Gate 1 | C | The lab job on the release commit: configurations 1 to 31 as expected, every characterised file signed off |
| Thu 7 Jan 14:00, deploy | P | A pull request setting `infra/probe/pins.json` to `{}`: production runs the candidate's prober, the candidate service and its queues' consumers go. The flag stays off. Canary checks of our own domains run in shadow |
| Thu 7 Jan, U-10 | P | The load test: `admin loadtest replay` as in Stage 1, then `admin loadtest run -checks 1 -domains 20 -within 1m -slowest 15m -p95 15m -probe-set r0.1 -suffix load.<lab domain> -email ...`. `-probe-set` fixes R0.1 for these lab checks only; the flag stays off. It fails on any limiter peak or an endpoint over 9 connections in one attempt or 18 in all |
| Thu 7 Jan, U-14 | P | The three denied requests below |
| Thu 7 Jan 17:00, Gate 2 | C | Panel record passes; V1(b) passes |
| Fri 8 Jan 09:00, go/no-go | C, P, M | Any "no" holds the release |
| Fri 8 Jan 10:00, enable | C | `admin flag set probe_set_r01 true -by C -reason "R0.1 release"`. C reads the first public checks within two hours |
| Roll-back | C or P | `admin flag set probe_set_r01 false -by ... -reason ...`. Checks already started under R0.1 finish under it |

### U-14: the three denied requests

With a session for each role (`aws sts assume-role`, or ECS Exec into a
running task):

```sh
# 1. The prober's role reads a record: AccessDenied.
aws s3api get-object --bucket pqr-results-<app> --key records/free/<digest>.json /dev/null
# 2. The worker's role (the report renderer) reads a shadow result: AccessDenied.
aws s3api get-object --bucket pqr-results-<app> --key results-shadow/groups/<region>/<run>/<group>-1.json /dev/null
# 3. Any role writes a record without the application key: AccessDenied.
aws s3api put-object --bucket pqr-results-<app> --key records/free/test.json --body /dev/null \
  --server-side-encryption AES256 --if-none-match '*'
```

Keep the three outputs in the release record.

## Afterwards

- The first panel run's A/A churn replaces the plan's Poisson assumption in
  `calc.py`'s table; note it in the release record.
- Remove `prober-candidate` from the pins (done by the Thursday deploy) and
  check the candidate's queues are empty.
- The weekly drop test runs on Mondays at 04:00 UTC through the canary; its
  failures raise `canary-failed`.
