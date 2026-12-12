# Runbook: restore drill

Stage 5 plan, "Restore drills"; X-10, SOC-27. Twice in Stage 5 for the US
stack (16 June, 15 September), from September for the EU stack too, and
quarterly in each region after that. The target is recovery within 8 hours
with at most 5 minutes' data loss within a region.

RDS restores to a time, not to a PostgreSQL restore point. The drill makes
that time exact: the services are stopped, every table's row count and
checksum are recorded in one snapshot, and the instance is restored to
that moment. Then the restored instance is compared table by table, and
the application's own checks run on it.

Everything below is for the US stack. For the EU stack use
`scripts/run-task.sh admin-eu`, region eu-central-1, and the subscription
`from_us`.

## Before

- Announce a 20-minute window for the portal and API; probes queue in SQS
  meanwhile and are applied after.
- One person runs the drill and another checks the record. Start a log
  with times; the clock for the 8 hours starts at step 5.

## Steps

1. **Stop the services.** Scale `web` and `worker` to zero in the `app`
   cluster, and wait until their tasks have stopped:
   `aws ecs update-service --cluster app --service web --desired-count 0`
   (and `worker`).
2. **Pause replication in.** As the master user (an admin task's `psql`,
   or the query editor), `ALTER SUBSCRIPTION from_eu DISABLE;`. The other
   stack keeps its slot here and catches up later.
3. **Record the point.**
   `scripts/run-task.sh admin drill point -name drill-2027-06-16 -out s3:results-shadow/admin/drill/2027-06-16.json`
   refuses while any other session is connected or a subscription is on.
   It writes every table's count and checksum to the admin tools' area of
   the results bucket and prints the time to restore to. Wait one minute after it
   prints.
4. **Resume.** `ALTER SUBSCRIPTION from_eu ENABLE;` and scale `web` and
   `worker` back to their usual counts. The service is back.
5. **Restore.** In the console or CLI, restore the instance `pqr` to the
   printed time (point-in-time restore, "custom" time) as a new instance
   named `pqr-drill-YYYYMMDD`, in the same subnet group and security group,
   with "Manage master credentials in Secrets Manager" and the `app-data`
   key. Record when it becomes available.
6. **Compare.**
   `scripts/run-task.sh admin drill compare -point s3:results-shadow/admin/drill/2027-06-16.json -host <restored address> -secret <the new instance's master secret ARN>`.
   It prints `DIFFERS` for any table whose count or checksum differs, then
   runs the application's checks on the restored instance (every migration
   applied, row-level security forced on every tenant table, the roles,
   the residency guard) and prints `SMOKE` for any failure. Exit 0 is a
   pass. The admin role can read only the secrets of `pqr-drill-*`
   instances.
7. **Record and remove.** Record the times (point, restore requested,
   available, compare passed), the point file and the compare's output in
   the compliance platform (SOC-27). Delete the drill instance without a final snapshot, and its
   secret goes with it.

## If it fails

- **A table differs.** Check that the restore used the printed time, not
  the local one, and that step 1's tasks had stopped before step 3 (the
  point refuses otherwise). If the restore time was right, the backups do
  not restore what we wrote: open an incident, keep the drill instance,
  and compare the table's rows by key.
- **A smoke check fails.** A migration recorded but not restored, or
  forced row-level security lost, means the restored database could not
  serve safely: open an incident before the next deploy.
- **Restore takes longer than 8 hours.** Record it; the instance class or
  storage throughput for restores is the first thing to change.

## Rehearsal

`admin drill rehearse -pgbin /usr/lib/postgresql/16/bin -dir /tmp/drill -rows 1000000`
runs the drill on a local PostgreSQL with a real named restore point: base
backup, writes, the point, a destructive mistake, recovery, compare. CI runs
it with 300,000 rows in the residency job.
