# Stage 6 configuration

What Stage 6 adds to the earlier stages' configuration. `infra/app/stage6.tf`
and `infra/eu` (`audit.tf`, `dsync.tf`, `dataapi.tf`, `operations.tf`) set
these in production and staging from the `stage6` section of
`infra/config.json`.

## infra/config.json

| Key | What |
|---|---|
| `stage6.audit_key_label`, `eu_audit_key_label` | The Ed25519 keys that sign audit checkpoints beside ML-DSA-65, by alias (`pqr-audit-ed25519-2027`, `pqr-audit-ed25519-eu-2027`) |
| `stage6.retired_audit_keys` | Earlier audit keys (`{label, key ARN}`), still published so older checkpoints verify |
| `stage6.stripe_meter_event`, `stripe_meter_id` | The Stripe meter the data API's usage is billed on; empty: usage is batched but not sent |
| `stage6.onprem_image` | The on-premises bundle by digest, from the public registry `pqr-onprem` |

## Secrets (`pqr-app` in Secrets Manager)

| Key | What |
|---|---|
| `workos_api_key` | Stage 4's single sign-on key; Stage 6's directory sync reads the broker's Events API and directory listings with it |
| `stripe_api_key` | A restricted Stripe key with write access to meter events and read access to meters |

## Environment

| Variable | Task | What |
|---|---|---|
| `PQR_AUDIT_ED25519_KEYS` | web | The audit keys to publish in `/export-keys.json` (JSON `[{label, key}]`) |
| `PQR_AUDIT_DELIVERY_ROLE` | web | The worker role a customer's bucket policy admits, shown on the audit page |
| `PQR_AUDIT_ED25519_KEY`, `PQR_AUDIT_ED25519_LABEL` | signing service | The audit key it signs checkpoints with |
| `PQR_ONPREM_IMAGE` | web | The bundle image shown in the instructions |
| `PQR_STRIPE_METER_EVENT`, `PQR_STRIPE_METER_ID`, `PQR_STRIPE_VERSION` | worker, admin | The meter; the v2 API version if not `2026-11-18.endive` |
| `PQR_WORKOS_API` | web, worker | The broker's API base, for tests against a fake; default `https://api.workos.com` |

## Per-tenant flags (the Enterprise tier)

| Flag | What it turns on |
|---|---|
| `profiles` | Custom profiles (`/app/settings/profiles`) |
| `dsync` | Directory sync (`/app/settings/directory`), and the routing of the directory's events |
| `audit_export` | Delivery of the audit chain to the customer's bucket, and the API's `audit` scope; the audit page and its downloads are every owner's |
| `onprem` | The on-premises verifier for the buyer (`/app/onprem`); suppliers always have it for their own endpoints (`/portal/onprem`) |

## Worker jobs

| Job | When | What |
|---|---|---|
| `profile_preview` | On save | A custom profile's preview on the tenant's portfolio |
| `audit_checkpoint` | Hourly | Signs every chain head that moved |
| `audit_verify` | Nightly | Checks every chain (`AuditChainsBroken`) |
| `audit_deliver` | Daily | Writes new records to customers' buckets |
| `dsync_poll` | Every minute | Reads the broker's events and applies them |
| `dsync_compare` | Nightly, and on linking | Repairs each mirror from the directory's listing |
| `platform_meter` | Hourly | Cuts and sends usage batches |
| `offline_sign` | On issue, and hourly | Signs batches; lapses those past their deadline |
| `freshness` | Hourly | `ObservedWithin26hPercent`, `EndpointsMonitored`, `SuppliersMonitored` |

## Alarms

`audit-chain-broken`, `audit-checkpoints-stopped`, `audit-delivery-failed`
(`docs/runbooks/audit.md`); `dsync-removals-paused`, `dsync-drift`,
`dsync-poll-stopped`, `dsync-tenant-failures`
(`docs/runbooks/directory-sync.md`); `meter-batch-unsent`
(`docs/runbooks/data-api.md`); `availability-{us,eu}-{fast,slow,daily}`,
`freshness-below-99-5` (`docs/runbooks/availability.md`).
