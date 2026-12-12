# Stage 4 configuration

What Stage 4 adds to the earlier stages' configuration. `infra/app/stage4.tf`
and `infra/sandbox` set these in production and staging.

## Per-tenant flags

| Flag | What it turns on |
|---|---|
| `evidence` | The supplier page's verifications, evidence, disputes and corrections |
| `handshake` | Buyers may issue signed-handshake challenges for a supplier |
| `exports` | Regulator packs (`/app/exports`) and contract clauses |
| `api` | The REST API and its keys and webhooks (`/app/settings/api`) |
| `sso` | Single sign-on settings (`/app/settings/sso`) |
| `method10` | Ratings with method 1.0 (role weights for discovered endpoints; observed and attested parts) |

## Global flags (`admin flag set NAME VALUE -by WHO -reason WHY`)

| Flag | What it turns on |
|---|---|
| `verifiers` | E3 verifiers (CBOM, configuration export, CMVP) |
| `agent` | The extraction agent's proposals |
| `signed_handshake` | Signed-handshake evidence uploads |
| `office_conversion` | The portal offers Word, Excel and PowerPoint uploads (the sandbox converts them when `PQR_SOFFICE` is set) |

## web

| Variable | What |
|---|---|
| `PQR_EXPORTS_BUCKET` | Regulator packs, kept 400 days |
| `PQR_EXPORT_KEYS` | JSON list of `{label, key}`: the current export key first, retired keys after, published at `/export-keys.json` |
| `PQR_EVIDENCE_IMAGE` | The supplier's signed-handshake container by digest |
| `PQR_WORKOS_CLIENT_ID` | Single sign-on through WorkOS; the API key is `workos_api_key` in the `pqr-app` secret. Unset: SSO is off |
| `PQR_REQUIRE_PASSKEYS` | `false` lets owners act without a passkey: development only |
| `PQR_STAFF_V3_GRADERS` | V3's outside graders (from `staff_sso.v3_graders`): they sign in like signers, to the blind view only |

## worker

| Variable | What |
|---|---|
| `PQR_EXPORTS_BUCKET` | Where packs are written |
| `PQR_EXPORT_SIGNER_FUNCTION` | The signing service (Lambda). Unset: each pack fails with a plain reason |
| `PQR_DISPUTE_ALERTS` | Where late dispute clocks are mailed |
| `PQR_CMVP_MIRROR` | The unofficial CMVP mirror for the cross-check; `-` turns it off |

## agent (its own service)

| Variable | What |
|---|---|
| `PQR_MODEL_API`, `PQR_MODEL_URL`, `PQR_MODEL_NAME` | The model API's wire format (`messages` or `chat`), address and model |
| `PQR_MODEL_KEY` | Its key (Secrets Manager `model-api-key`, set by hand) |
| `PQR_CONVERTED_BUCKET` | The sandbox's text, read for extraction |

The agent loads no application secret. Its security group allows HTTPS only
to the model API's published ranges (`stage4.model_cidrs` in
`infra/config.json`), PostgreSQL, and the VPC endpoints.

## packsigner (Lambda)

| Variable | What |
|---|---|
| `PQR_EXPORT_KEY` | The ML-DSA-65 key's ARN; only this function may sign with it |
| `PQR_EXPORT_KEY_LABEL` | The label in key identifiers, e.g. `pqr-export-2027` |

## converter (sandbox)

| Variable | What |
|---|---|
| `PQR_SOFFICE` | LibreOffice's `soffice`; set, Office files are converted with macros off |

## config.json

| Key | What |
|---|---|
| `stage4.model` | `api`, `url`, `name` of the chosen model; an empty `url` leaves the agent off |
| `stage4.model_cidrs`, `stage4.model_cidrs_v6` | The model API's published addresses |
| `stage4.workos_client_id` | WorkOS's client ID |
| `stage4.export_key_label`, `stage4.retired_export_keys` | The current key's label and earlier keys still published |
| `stage4.evidence_image` | The supplier's container by digest, after release |
