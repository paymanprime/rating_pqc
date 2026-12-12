# Stage 3 configuration

What Stage 3 adds to `docs/stage1/configuration.md` and
`docs/stage2/configuration.md`. `infra/app/stage3.tf`, `infra/sandbox` and
`infra/probe` set these in production (and, for the app stack, in staging).

## Per-tenant flags

Stage 3's features are switched per buyer, not globally (Stage 3 plan,
"Release" and "Roll-back"). `admin tenant flag TENANT FLAG on|off -by NAME
-reason WHY` changes one and records it in the audit log.

| Flag | What it turns on |
|---|---|
| `import` | Supplier import (CSV) and discovery of each supplier's endpoints |
| `campaigns` | Evidence requests by email, reminders on days 7 and 14, the supplier portal for this buyer's requests |
| `monitoring` | Daily monitoring of every endpoint of the buyer's suppliers (a target is monitored while any buyer with the flag on lists it) |
| `ratings` | Scores, the triage list and rating emails. Off hides them and leaves monitoring and campaigns running |

## web, worker and admin

| Variable | Used by | What |
|---|---|---|
| `PQR_DB_USER`, `PQR_DB_PASSWORD` | web, worker | `pqr_app` and its password (Secrets Manager `db/pqr_app`, injected by ECS). With both set, `PQR_DB_SECRET_ID` is not read. The `migrate` and `admin` containers keep the master user |
| `PQR_DB_APP_PASSWORD`, `PQR_DB_GRADER_PASSWORD` | migrate, admin | The two roles' passwords, which `admin migrate` sets after migrating (`db/pqr_app`, `db/pqr_grader`) |
| `PQR_DB_GRADER_USER`, `PQR_DB_GRADER_PASSWORD` | web | `pqr_grader` and its password, for the grading queue's own pool. Set only when single sign-on is configured |
| `PQR_STAFF_ISSUER`, `PQR_STAFF_CLIENT_ID`, `PQR_STAFF_EMAILS` | web | The signer's OpenID Connect issuer and client, and the addresses allowed in (from `staff_sso` in `infra/config.json`). Unset: `/staff/` is off |
| `PQR_STAFF_CLIENT_SECRET` | web | The client secret (Secrets Manager `staff-sso-client-secret`, set by hand) |
| `PQR_QUARANTINE_BUCKET`, `PQR_QUARANTINE_KMS_KEY` | web, worker | Where supplier uploads land and the key the upload form names. The application cannot read either |
| `PQR_CONVERTED_BUCKET` | web, worker | The sandbox's page images and text, which the grading queue shows |
| `PQR_CONVERSION_RESULTS_QUEUE` | worker | The sandbox's reports on each upload |
| `PQR_SES_EVENTS_QUEUE` | worker | Bounces and complaints for campaign mail (the free check's events topic also feeds it) |
| `PQR_CAMPAIGN_FROM`, `PQR_CAMPAIGN_CONFIG_SET` | web, worker | `requests@<domain>` and the `campaigns` SES configuration set |
| `PQR_MAX_UPLOAD_MB` | web | Largest upload; default 25 |
| `PQR_CONTACT_EMAIL` | web | Shown on the portal's pages |

The application's secrets (`PQR_APP_SECRET_ID`) are as in Stage 1; the buyer
app, portal and staff keys are derived from them by purpose, so no new secret
is needed.

## converter (sandbox account)

| Variable | What |
|---|---|
| `PQR_CONVERT_QUEUE` | The sandbox's queue of upload events from the quarantine bucket |
| `PQR_QUARANTINE_BUCKET` | Read with the quarantine key, which only this task's role may use |
| `PQR_CONVERTED_BUCKET` | Where page images and text go (application account) |
| `PQR_CONVERSION_RESULTS_QUEUE` | Where the report on each upload goes (application account) |
| `PQR_CONVERTED_KMS_KEY` | Optional: a key ARN to name when writing; by default the bucket's |

`convert netcheck` is the same image with one argument: it tries a DNS
lookup and a connection out and exits 0 only if both fail.

## prober (probe hosts)

| Variable | What |
|---|---|
| `PQR_DNSSEC_RESOLVER` | The VPC resolver (`169.254.169.253:53` by default), which validates DNSSEC: the DNSKEY probe reads its AD bit |
| `PQR_SCANNER_ZONE` | The scanner's zone; the SSH probe's client version string and the mail probe's EHLO name come from it |

## Validation tools (admin)

`admin v2` and `admin v4` read and write files as the other admin tools do
(`internal/tools/files`): a local path, `-`, or
`s3:results-shadow/admin/...` in the results bucket. They connect as
`pqr_app` with `PQR_DB_APP_PASSWORD`, which the admin task already has, so
they read through the same policies as the worker: a V4 snapshot holds only
the answers released to that buyer. Locally, `PQR_APP_DATABASE_URL` gives
the connection instead. The page-time budget of `TestPagesAt500Suppliers` can be changed
with `PQR_PAGE_BUDGET_MS` on a slow machine.

## config.json

| Key | What |
|---|---|
| `accounts.sandbox`, `accounts.staging` | The two new accounts' IDs, once the org stack has created them |
| `probe_regions.euc1`, `probe_vpc_cidrs` | The third probe region and its VPC range (`10.52.0.0/16`) |
| `staff_sso` | `issuer`, `client_id` and `emails` for the signer's sign-in |
| `sandbox_applied` | `true` once the sandbox stack is applied; the app stack then sends the quarantine bucket's events to it |
| `staging_zone_name_servers` | The staging zone's name servers, once the staging workspace is applied; production then delegates `staging.<domain>` |
