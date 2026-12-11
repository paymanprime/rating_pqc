# Runbook: launch day, Friday 18 December

Every step has an owner and a check (Stage 1 plan, Appendix "Launch-day
runbook"). A failed check stops the sequence until the go/no-go group of
three agrees what to do. From 18:00 Thursday only launch-blocking fixes are
deployed, and every deploy on Friday needs two people present.

| Time | Who | Step | Check |
|---|---|---|---|
| 07:30 | P | Dashboards and alarms reviewed | No alarm open; `canary_run` green for six hours |
| 07:45 | C | Reference data and deny list | Root-store snapshot under 48 hours old (`refdata show -source chrome_root_store`); deny list under 12 hours old (prober health: `serial`, `age_seconds`) |
| 08:00 | P | External services | Large certificate-search plan active; SES in production; Siteverify answering (a test submission from the preview allowlist) |
| 08:15 | M | Pages | Terms, privacy and method pages live with counsel's final text |
| 08:30 | All | Go-ahead | Three yeses recorded in the launch channel |
| 09:00 | P | `admin flag set free_check_public true -by P -reason "launch"` | The change is in `flag_change`; the form loads from outside our network without the preview notice |
| 09:05 | M | First public check, of our own domain | Report within 60 minutes; class A; hybrid |
| 09:30 | M | Launch post and outreach emails | — |
| 10:00–17:00 | C, P | Every report read within two hours of delivery | Any doubtful class B goes to C at once (`docs/runbooks/free-check.md`, "A wrong class B") |
| 12:00, 15:00 | P | Capacity review | Certificate-search budget (`CTWholeDomainBudgetLeftPercent`); `results-events` age; the share of checks delivered within 45 minutes |
| 18:00 | All | Day review | Counts, class mix, failures, complaints; decide Saturday's daily ceiling |

## Hypercare, 19 to 23 December

C and P alternate as primary and secondary on call by day; M owns the
support and scanning inboxes. A founder reads every report within two hours
for the first 100 checks, then one in five. The daily review covers checks
submitted and the share verified, the class mix and the share not measured,
the share that used the fast path, the 60-minute objective, and complaints
and opt-outs. An unexpected rise in class B is investigated before it is
believed.

Useful queries (read-only, from an admin task with `psql` or `admin status`):

```sql
-- the 60-minute objective, last seven days
SELECT percentile_cont(0.95) WITHIN GROUP (ORDER BY delivered_at - verified_at)
FROM free_check WHERE delivered_at > now() - interval '7 days';
-- class mix today
SELECT COALESCE(class, status), count(*) FROM endpoint e JOIN free_check c ON c.id = e.check_id
WHERE c.created_at > current_date GROUP BY 1 ORDER BY 1;
```
