# Stage 2 configuration

What Stage 2 adds to `docs/stage1/configuration.md`. `infra/app/freecheck.tf`
and `infra/probe/freecheck.tf` set these in production.

## Feature flag

| Flag | Default | What |
|---|---|---|
| `probe_set_r01` | off (migration 0003) | Off: Stage 1's three probes in version 1 groups. On: R0.1, adding P4's four hellos and the drop and draft tests after P1 completes. A check's probe set is fixed when it is first planned (`free_check.probe_set`), so turning the flag off never changes a check in flight. The method page shows the R0.1 section only while it is on |

Lab checks may fix their own probe set (`NewCheck.ProbeSet`): the canary's
Monday 04:00 UTC run and `loadtest run -probe-set r0.1` use R0.1 whatever the
flag says. A requester's check cannot.

## web, worker and admin

| Variable | Used by | What |
|---|---|---|
| `PQR_CANDIDATE_QUEUES` | admin | JSON map of region to the release candidate's FIFO queue (`probe-jobs-candidate.fifo`), for `admin panel run` |
| `PQR_PROBE_QUEUES` | worker, admin | As in Stage 1; the panel's production runs use it too |
| `PQR_RESULTS_BUCKET` | worker, admin | As in Stage 1. The worker reads `records/` (the checker) and may not read `results-shadow/`; the admin task reads `results-shadow/` and writes `results-shadow/admin/`, `results-shadow/v1b-input/` and the Radar results |
| `PQR_RADAR_SECRET_ID` | admin | Secrets Manager `radar-api-token`: a Cloudflare token with Radar read access, for `admin v1b radar`. Only the admin task may read it |

## prober (probe hosts)

| Variable | What |
|---|---|
| `PQR_RECORDS_KMS_KEY_ID` | Optional: a key ARN to name when writing records. By default the bucket's default (the application key) applies; the bucket refuses any other key |
| `PQR_HEALTH_ADDR` | `127.0.0.1:9100` for production; `127.0.0.1:9101` for the release candidate on the same host |
| `PQR_PROBE_QUEUE_URL` | Production's `probe-jobs.fifo`, or the candidate's `probe-jobs-candidate.fifo` |
| `KO_DATA_PATH` | Set by ko (`/var/run/ko`); `prober v1b` runs `$KO_DATA_PATH/openssl`, the static OpenSSL 3.6.5 the image carries (`-openssl` overrides) |

`prober v1b -run ID -phase first|rerun` is the V1(b) mode, run as the
`prober-v1b` one-off task (`scripts/run-task.sh v1b REGION ...`). It reads
`results-shadow/v1b-input/<run>/<phase>.json` and writes
`results-shadow/v1b/<run>/<phase>-<region>.json`.

## Deploy pins (`infra/probe/pins.json`)

| Key | Value | Effect |
|---|---|---|
| `prober` | an image by digest | Production's prober stays at that build |
| `prober-candidate` | an image by digest, or `"build"` | A release candidate runs beside production on every probe host, taking the panel's groups from its own queue; V1(b)'s task uses its image |

`{}` deploys this build's prober and no candidate. The deploy refuses any
other key or a tag in place of a digest, and verifies every image's
signature.

## Storage

| Prefix (results bucket) | Written by | Read by |
|---|---|---|
| `records/free/<digest>.json` | prober, once (`If-None-Match`), under the application key | the checker job (worker); never the prober |
| `results-shadow/groups/...` | prober (shadow groups: panel runs) | admin; never the worker |
| `results/groups/<region>/00000000-.../` | Stage 1's prober (the panel's version 1 baseline runs) | admin, under panel run IDs only; ingest ignores them |
| `results-shadow/v1b-input/`, `results-shadow/v1b/` | admin; probers (results) | probers (inputs); admin |
| `results-shadow/admin/` | admin (`internal/tools/files`) | admin |

## Metrics and alarms (`PQR/FreeCheck`)

| Metric | Alarm | What |
|---|---|---|
| `RecordCheckFailed` | | One per record that fails the checker, as it happens |
| `RecordCheckFailuresLastHour` | `record-check-failed` (same day, above 0) | Records that failed in the last hour |
| `RecordsUncheckedAfterAnHour` | `records-unchecked` (same day, above 0 for 10 minutes) | Records still unchecked an hour after they were noted |
| `EndpointsLastDay.P4.<class>`, `EndpointsLastDay.Drop.<finding>` | | The distribution of P4 classes and drop findings across the last day's free checks |

The `pqr-probe-set-r01` dashboard shows all four. Panel and V1(b) results are
release records, not metrics.

## Lab

| Where | What |
|---|---|
| `lab/stage2/compose.yaml` | Configurations 1 to 31 on one MTU-1500 network, and the `r1` profile for 32 to 40 |
| `lab/stage2/expected/NN.json` | Each configuration's expected results; `kind` S (specified) or C (characterised), `status` frozen or awaiting, `characterise` for fields still open |
| `labrun` flags | `-dir`, `-anchors`, `-only 1,2,...`, `-all` (include R1's), `-parallel`, `-out`, `-resolve host[:port]=ip:port`, `-timeout`, `-wait` |
| `.github/workflows/lab.yml` | On every pull request (a required check; it builds and runs the lab only when the change touches the probe, classifier, lab or runner), pushes to main and nightly. The `lab-observed` artifact holds every observation; the log lists the fields awaiting sign-off |

## Tests

| Variable | What |
|---|---|
| `PQR_OPENSSL`, `PQR_V1B_SERVER` | Run `TestHarness` against an OpenSSL 3.5+ binary and a server offering X25519MLKEM768 (nightly in CI) |
| `PQR_SAMPLE_OUT` | `report` `TestWriteSample` regenerates `docs/stage2/sample-report.*` there |
