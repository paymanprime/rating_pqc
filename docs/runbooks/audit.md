# Runbook: the audit log

Since Stage 6 every tenant has a chain of its own in `audit.log`: each
record's SHA-256 covers the one before it (`audit.canon`, nine fields, the
same canonical form the published verifier `auditlog` computes). Supplier
and staff records go to the platform chain (tenant
`00000000-0000-0000-0000-000000000000`). Nothing can update or delete a
record; the only exceptions are a tenant's import into this stack and the
purge of a moved tenant from the stack it left, both done by the admin
task as `pqr_owner` (`internal/tools/tenants/move.go`).

Every hour the worker signs each head that moved (`audit.checkpoint`):
ML-DSA-65 under the context `pqr.example audit checkpoint v1` with the
export key, and Ed25519 with the audit key, both through the signing
service. The Stage 3 log (`pqr.audit_log`) is closed; its head is in
`audit.legacy`, signed once, and each chain's first record after it names
it (`audit.chain-continued`).

## Alarm: audit-chain-broken

The nightly check (`audit.broken()`, metric `AuditChainsBroken`) found a
chain whose records do not hash to its head, or a checkpoint that no
longer matches its chain. The database's own rules make this impossible
without the owner role, so treat it as an incident at once.

1. `scripts/run-task.sh admin audit check` (or `admin-eu`) prints each
   broken chain and the first record that does not verify.
2. Do not repair anything yet. Snapshot the database (`aws rds
   create-db-snapshot`) and export the tenant's records and checkpoints
   from the snapshot: the checkpoints, signed outside the database, show
   what the chain was at each hour.
3. Find who connected as `pqr_owner` or the master user (CloudTrail, RDS
   logs) since the last good checkpoint. Tell the security lead and the
   privacy lead the same day; the tenant is told under the incident
   process.
4. The chain is not rewritten. Records after the break stay as they are;
   a statement of what happened is appended as a new record
   (`audit.incident`), and the checkpoint before the break is the anchor
   customers verify from.

## Alarm: audit-checkpoints-stopped

The hourly job did not run for three hours. Records are still chained;
they are just not signed.

1. Look at the worker's log for `audit_checkpoint`: a failure from the
   signing service names the cause (KMS permissions, the function
   throttled or missing).
2. Once fixed, `scripts/run-task.sh admin audit checkpoint` signs every
   head that has moved since its last checkpoint. Nothing is lost: the next
   checkpoint covers every record since the last one.

## Alarm: audit-delivery-failed

A daily delivery to a customer's bucket failed. The customer's audit
screen already shows the error; the next day's run retries from the last
record delivered, so nothing is skipped.

- `AccessDenied`: the customer's bucket policy does not admit our worker
  role under `pqr-audit/<tenant id>/`. Send them the statement on their
  audit screen.
- `PermanentRedirect` or `AuthorizationHeaderMalformed`: the bucket is in
  another region. Delivery goes to buckets in the tenant's stack's region
  only; ask them for one there.
- `NoSuchBucket`: they removed it. Their owner can turn delivery off on the
  screen, or name another bucket.

## Customers who verify

A customer downloads the chain (`/app/audit/export.jsonl`, or the API with
a key holding the `audit` scope) and the checkpoints, and runs
`pqr-audit-verify -tenant ID -keys export-keys.json -export chain.jsonl
-checkpoints checkpoints.json`. It checks every hash and link, that each
checkpoint is signed by a published key and matches the chain, and that
each line's SIEM fields agree with its chained record. It prints the last
record it checked: they keep that, and next time verify from it (`-after
SEQ -anchor HASH`).

Records written after the last checkpoint (up to an hour) are chained but
not yet signed: a cut-off tail that short cannot be detected from one
export alone. The verifier says how many records are unsigned.
