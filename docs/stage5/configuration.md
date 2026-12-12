# Stage 5 configuration

What Stage 5 adds to the earlier stages' configuration. `infra/app/stage5.tf`
and `infra/eu` set these in production and staging from the `stage5`
section of `infra/config.json`.

## infra/config.json

| Key | What |
|---|---|
| `stage5.eu.region`, `backup_region`, `vpc_cidr` | The EU stack: eu-central-1, backups copied to eu-west-1, 10.70.0.0/16 |
| `stage5.eu.applied` | Set after the EU stack's first apply and a build: the EU stack runs its replicated images, the US stack publishes the EU export key and gives its admin task the EU replication peer, and the probe hosts run the EU prober |
| `stage5.eu.live` | The EU stack takes tenants: the US stack names its address for redirects and the sign-in page |
| `stage5.eu.model` | `api` (`bedrock`) and `name` (the EU inference profile; empty: no agent in the EU) |
| `stage5.eu.export_key_label` | The EU export key's alias (`pqr-export-eu-2027`) |
| `stage5.eu.staff_client_id`, `workos_client_id` | Staff sign-in and WorkOS in the EU |
| `stage5.us.backup_region`, `vpc_cidr` | us-west-2; the US VPC (for the peering rules) |
| `stage5.defer_to_eu` | The US stack skips hosts the EU stack probed in the last 36 hours |
| `stage5.mtc` | The probe hosts' MTC setting (`PQR_MTC`); empty: detection off |
| `stage5.mtc_plan` | The workers plan weekly MTC detection |
| `staff_sso.analysts` | The evidence analysts' addresses |
| `allowed_regions` | Adds eu-west-1 (the organisation's region policy) |

## Per-tenant flags

| Flag | What it turns on |
|---|---|
| `connector` | The risk-platform connector (`/app/settings/connector`) and its hourly pass |

## Global flags (`admin flag set NAME VALUE -by WHO -reason WHY`)

| Flag | What |
|---|---|
| `method11_notice` | When method 1.1's notice starts (a JSON timestamp): 1.1 is previewed beside the method in force |
| `method11_from` | When method 1.1 comes into force; must be after the notice |
| `connectors` | The kill switch for every connector (on by default) |

## Every service

| Variable | What |
|---|---|
| `PQR_REGION` | This stack's region: `us` or `eu` |
| `PQR_REGION_URLS` | The regions' base URLs, `us=https://...,eu=https://...`, for redirects, 421 answers and the sign-in page |
| `PQR_LAB_ANCHORS_BUCKET`, `PQR_LAB_ANCHORS_KEY` | EU stack: where the lab's published roots are (the US stack's results bucket) |

## admin (and the migrate step)

| Variable | What |
|---|---|
| `PQR_STACK` | `us` or `eu`: the stack's identity, set once by the migrate step on a database with no tenants |
| `PQR_DB_REPLICATION_PASSWORD` | The replication role's password (from the stack's `db/pqr_replication` secret); the migrate step creates or updates the role |
| `PQR_REPLICATION_PEER_HOST`, `PQR_REPLICATION_PEER_SECRET` | The other stack's database and its replication role's secret (an ARN in the other region), for `residency subscribe` |
| `PQR_REPLICATION_PEER` | Instead of the two above: a key=value connection string (tests and local use) |

## worker

| Variable | What |
|---|---|
| `PQR_DEFER_TO` | `eu` on the US stack once replication runs: hosts the EU probed are not probed again |
| `PQR_MTC_PLAN` | `true`: plan weekly MTC detection on browser-facing endpoints |
| `PQR_GRADING_ALERTS` | Where the weekly double-grading review mails an alert (the signer) |

## web

| Variable | What |
|---|---|
| `PQR_STAFF_ANALYSTS` | Comma-separated evidence analysts: they may sign in as staff and grade the queue only |
| `PQR_SECURITY_CONTACT` | Where vulnerability reports go (default `security@` the site's domain) |

## prober

| Variable | What |
|---|---|
| `PQR_MTC` | `ext=<code point>;cas=<trust anchor ID>,...`: the TLS extension and the MTC CAs to ask for; unset, MTC jobs report "not set" |
| `PQR_RESULTS_REGION` | The EU prober: the results bucket's region |

## agent

| Variable | What |
|---|---|
| `PQR_MODEL_API` | `bedrock` in the EU stack: the task role calls Bedrock |
| `PQR_MODEL_NAME` | For `bedrock`, the inference profile ID (`eu.anthropic.claude-...`) |

## Repository variables (standing tests)

| Variable | What |
|---|---|
| `PQR_MTC` | As the prober's, for the nightly live MTC test |
| `PQR_MTC_OFFER`, `PQR_MTC_NONE` | `host:port,...` endpoints that offer an MTC, and that do not (X-05) |
