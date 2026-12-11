# Runbook: the free check

The first action for each situation (Stage 1 plan, "Operations"), and how to
take it. `admin` commands run as one-off tasks of the `admin` task definition
in the application account's `app` cluster (private subnets, `admin-task`
security group); every flag change needs `-by` and `-reason` and is kept in
`flag_change`.

## Alarms

| Alarm | Urgency | First look |
|---|---|---|
| `check-over-45-minutes` | Immediate | Worker logs for the check; `admin status -check ID`. Groups still `sent`? Probe regions' queues; prober logs |
| `failed-checks` | Immediate | `failed_reason` of the failed checks; the discarded job's `last_error` |
| `canary-failed`, `canary-class-changed` | Immediate | `canary_run.detail`; is the lab host up? Did the classifier or the lab change? |
| `ct-budget-low` | Information | See "Certificate-search quota exhausted" |
| `probe-retries` | Same day | Which region failed first: a region in trouble, or a destination dropping us |
| `results-events-older-than-10-minutes` | Immediate | Worker tasks running? `results-events` DLQ |
| `siteverify-errors-over-5-percent` | Immediate | See "Siteverify down" |
| `database-cpu-over-80`, `database-storage-over-80` | Same day | Performance Insights; `purge` runs daily |
| `endpoint-review` | Same day (C) | `admin review list`, then `admin review resolve` |

## Situations

**Certificate-search quota exhausted.** Nothing: the fast path takes over
automatically and the reports say so. If the backlog exceeds an hour, lower
the daily ceiling (`Quotas["total"]` needs a deploy) or set
`free_check_public` false until the next hour.

**Certificate-search service down.** Discovery falls back by itself: a
domain whose search fails is checked at its apex and `www` only, with a note
in the report. Typed hosts are unaffected.

**One probe region down.** Remove the region from `PQR_PROBE_REGIONS` (a
deploy of the app stack); groups then go to the other region and the retry
step does nothing. Groups already sent to the dead region are resent by the
watchdog after 10 minutes and given up after 20.

**Deny list stale, probes stopped.** Probe hosts refuse every group while
their list is more than 24 hours old (`docs/runbooks/denylist-stale.md`).
Groups wait on the queue (one hour) and checks reach their 45-minute
deadline with endpoints "not measured". Repair the publisher; probing
resumes with the next good list. Re-run the affected checks with
`admin rerun -reclassify` only if they were measured meanwhile; otherwise
the requesters submit again.

**A wrong class B reported (severity 1).**
1. `admin flag set hold_reports true -by <you> -reason "wrong B, incident <n>"`:
   delivery stops at once (deliver jobs wait in five-minute snoozes).
2. Fix the classifier; add a fixture that reproduces the case; release.
3. For every affected check: `admin rerun -check ID -reclassify -by <you>
   -reason "<incident>"`. Reports are re-rendered and re-delivered under the
   same links.
4. Turn `hold_reports` off; within 24 hours send each affected requester an
   explanation; write the post-mortem.

**A complaint about scanning.** Apply an opt-out for the scope at once
(`docs/runbooks/complaint.md`); reply within four business hours with the
job log: the observation rows for the address (`observation.dst_addr`,
`started_at`, `src_addr`) and the group's limiter peaks
(`probe_group.result_meta`).

**Siteverify down.** The form refuses checks by itself and says so; nothing
else to do. Post a notice if it lasts.

**Database lost.** Restore to a new instance from point-in-time recovery
(recovery point five minutes, recovery time about two hours), point
`PQR_DB_HOST` at it (deploy), then re-run the checks that were in flight:
those not `delivered`, `expired` or `failed` (`admin rerun` for those past
classification; the rest by asking the requesters to submit again).

**The lab host stopped.** The canary fails hourly until it is started;
nothing else depends on it. Starting it reuses its saved PKI.
