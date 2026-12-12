# Runbook: the deny list is not being published

Alarm `denylist-not-published-12h` (probe hosts stop probing at 24 hours).

1. Check the `denylist` schedule and the last task's logs in `/pqr/denylist`.
2. "does not verify": the current list was not signed by our key. Do not
   overwrite it. Find out who wrote it (trail data events on the deny-list
   bucket) and treat it as a security incident.
3. "another publisher wrote this serial first": two runs raced; the next run
   proceeds normally. Repeated races mean two schedules exist.
4. KMS errors: check the task role still has `kms:Sign` on `alias/denylist-signing`.
5. Once fixed, run `denylist publish` by hand and confirm a probe host accepts
   it (`denylist verify -pub key.pem -file signed.json`).
