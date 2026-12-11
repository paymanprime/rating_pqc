# Stage 1 configuration

The services read their settings from the environment; `infra/app/freecheck.tf`
and `infra/probe/freecheck.tf` set them in production.

## web, worker and admin (`internal/appenv`)

| Variable | Used by | What |
|---|---|---|
| `AWS_REGION` | all | The application account's region |
| `PQR_BASE_URL` | all | `https://<domain>`; links in emails and the CSRF origin |
| `PQR_SITE_HOST` | worker, admin | Our own site, measured by the canary |
| `PQR_APP_SECRET_ID` | all | Secrets Manager `pqr-app`: `token_key`, `csrf_key` (base64, 32 bytes or more) and `turnstile_secret`. For local runs, `PQR_APP_SECRETS` holds the JSON itself |
| `PQR_DB_SECRET_ID`, `PQR_DB_HOST`, `PQR_DB_NAME` | all | The RDS-managed master secret and the instance; or `PQR_DATABASE_URL` |
| `PQR_DB_SSLROOTCERT` | all | The RDS CA bundle for `sslmode=verify-full`; without it the connection is encrypted (`require`) and the database forces TLS |
| `PQR_REPORTS_BUCKET` | web, worker | Report files, under `reports/<check>/` |
| `PQR_RESULTS_BUCKET` | worker | Probe results and transcripts; the lab's roots |
| `PQR_REFDATA_BUCKET` | worker | The Stage 0 reference data |
| `PQR_DENYLIST_BUCKET`, `PQR_DENYLIST_KEY_ID` | worker | The signed deny list and the key that verifies it |
| `PQR_REFUSE_PREFIXES` | worker | Our VPC ranges, never probed |
| `PQR_MAIL_FROM`, `PQR_SES_CONFIG_SET` | web, worker | Sender and SES configuration set |
| `PQR_METRICS_NAMESPACE` | web, worker | `PQR/FreeCheck` |
| `PQR_PROBE_QUEUES`, `PQR_PROBE_REGIONS` | worker | JSON map of region to FIFO queue URL; the regions in use, in order. Dropping a region (runbook: one probe region down) makes the retry step a no-op |
| `PQR_RESULTS_EVENTS_QUEUE` | worker | S3 notifications for `results/groups/` |
| `PQR_CERTSPOTTER_SECRET_ID`, `PQR_CT_PLAN`, `PQR_CT_BASE_URL` | worker | The certificate-search key, the plan (`large`), and the load test's replay server |
| `PQR_DNS_SERVER` | worker | Resolver `host:53`; default the first in `/etc/resolv.conf` |
| `PQR_TYPST`, `PQR_PDF_OPTIONAL` | worker | The pinned Typst (`/var/run/ko/typst`); `true` delivers without a PDF if it fails |
| `PQR_LAB_ANCHORS_KEY` | worker | `results/lab/anchors.pem` |
| `PQR_CANARY_LAB_DOMAIN`, `PQR_CANARY_EMAIL` | worker, admin | The lab's domain and where canary reports go |
| `PQR_TURNSTILE_SITE_KEY` | web | Public site key |
| `PQR_SCANNER_INFO_URL`, `PQR_CONTACT_EMAIL` | web | Footer links |
| `PQR_CERT_BUCKET`, `PQR_CERT_CHAIN_KEY`, `PQR_CERT_KEY_KEY` | web | The site certificate from `sitecert` |

Local development: `web -dev 127.0.0.1:8000` serves plain HTTP with
`PQR_DATABASE_URL`, `PQR_APP_SECRETS` and Cloudflare's test site key
`1x00000000000000000000AA`.

## prober (probe hosts)

| Variable | What |
|---|---|
| `AWS_REGION` | The host's region (its queue's) |
| `PQR_APP_REGION` | The application account's region (buckets and keys) |
| `PQR_PROBE_QUEUE_URL` | This region's `probe-jobs.fifo` |
| `PQR_RESULTS_BUCKET`, `PQR_DENYLIST_BUCKET`, `PQR_DENYLIST_KEY_ID` | Write results; read and verify the deny list |
| `PQR_SOURCE_ADDR` | Default: the instance's public IPv4 from IMDSv2 |
| `PQR_REFUSE_PREFIXES` | Our VPC ranges |
| `PQR_HEALTH_ADDR` | Default `127.0.0.1:9100`; answers 503 while the list is stale |

## lab (lab host)

`lab -domain lab.<scanner zone> -aia-base http://aia.lab.<scanner zone>
-state /var/lib/pqr-lab/pki.json`, with `AWS_REGION`, `PQR_APP_REGION` and
`PQR_RESULTS_BUCKET` for publishing the roots.
