# Runbook: a handshake record failed the checker

Alarms `record-check-failed` (a record failed in the last hour) and
`records-unchecked` (a record still unchecked an hour after it was noted).
Both are same-day. Neither affects reports: a record is evidence kept beside
an observation, and the observation was already classified.

## `record-check-failed`

1. Find the failures: `record_check` rows with `outcome = 'failed'`, newest
   first. `detail` says what failed: the digest, the handshake (a Finished
   that does not verify, a decryption failure), or the claim (the recorded
   group, version or suite differs from what the handshake shows).
2. Which endpoint and check: `observation.record_digest` names the
   observation; its endpoint and check follow.
3. Decide which it is:
   - **A capture bug** (ours): several failures across unrelated servers,
     usually after a prober deploy. Roll the prober back (`infra/probe/pins.json`
     with the previous digest), then fix. Records already written stay as
     evidence of the bug.
   - **A server that misbehaves** in a way worth knowing about: one server,
     reproducible. Re-run the endpoint from a probe host with
     `openssl s_client -msg` and keep the output with the record.
4. `outcome = 'unsupported'` is not a failure: a suite or signature scheme
   the checker does not implement. If one recurs, add it to `probe/record`.

## `records-unchecked`

1. Worker tasks running? The checker is a `check_record` job in the worker's
   queue; look for it in `job` (state, attempts, `last_error`).
2. A read error repeated three times marks the record failed ("record
   unreadable"). Many at once: the worker's role lost `s3:GetObject` on
   `records/*` or `kms:Decrypt` on the application key.
3. Once the worker is healthy the backlog clears by itself; the alarm
   clears when nothing is older than an hour.
