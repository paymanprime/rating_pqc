# Runbook: residency between the US and EU stacks

Each stack keeps its tenants' data to itself. Two things cross, by
PostgreSQL logical replication over the VPC peering connection: public
observations (schema `obs`) and the region directory (schema `directory`,
each tenant's opaque identifier and region). Each stack publishes its own
rows (`pqr_shared`) and subscribes to the other's with `origin = none`, as
the replication role `pqr_replication`, which can read nothing else.
Replicated observations land in `pqr.obs_inbox`, and monitoring applies
them each minute.

## Alarm: residency-violation

The guard (`residency.violations()`) runs after every migration, hourly in
the worker (metric `ResidencyViolations`), and in the deploy. Any row is a
way tenant data could cross. Act at once.

1. See what it found: `scripts/run-task.sh admin residency check` (or
   `admin-eu`). Each line is a problem and its detail:
   - `published outside obs and directory`, or `publication not limited to
     named tables`: someone changed the publication. Restore it:
     `admin residency publish` sets it back to the shared tables by name.
   - `tenant or personal column in a shared table`, or `shared table
     references ...`: a migration added one. Stop the deploy, revert the
     migration in a new one, and treat what replicated meanwhile as below.
   - `subscription forwards replicated rows`: the subscription was
     recreated without `origin = none`. `ALTER SUBSCRIPTION ... SET (origin =
     none)` as the master user, then check again.
   - `replication role can read X`: a grant reached `pqr_replication`.
     `REVOKE ALL ON X FROM pqr_replication`. Nothing replicates through a
     grant alone, but the role's credentials cross networks.
2. If tenant data may have reached the other stack, it is an incident:
   disable the subscription on the receiving side (`ALTER SUBSCRIPTION
   from_us DISABLE`), find and delete the rows there, record what crossed
   and for how long, and tell the privacy lead and counsel the same day.
3. `admin residency check` on both stacks must print no violations before
   the alarm is closed.

## Alarm: database-replication-slot

The other stack's subscription has fallen more than 1 GB behind, and this
database is keeping WAL for it, which uses storage.

1. Is the other database up? Is the peering connection active, and do the
   database security groups still admit the other side's subnets on 5432?
2. On the subscribing side, `SELECT * FROM pg_stat_subscription` shows the
   worker and its last message; the database log shows connection or
   permission errors (a rotated replication password: re-run the migrate
   step on the publishing side, then `ALTER SUBSCRIPTION ... CONNECTION`).
3. If the other stack will be down for long, drop its slot here only as a
   last resort: the subscription must then be recreated with `-copy`.

## Replication stopped (observations not arriving)

`pqr.obs_inbox` stops growing, and the US stack probes hosts it would have
deferred to the EU. Check `pg_stat_subscription` on both sides, then the
slot alarm's steps. Nothing is lost while the slot exists; the subscriber
catches up on its own.

## Setting up again

On a rebuilt stack: the migrate step sets the stack identity and the
replication role; then, as in the manual steps, `residency publish` on
both, `subscribe -name from_us -copy` in the EU and `subscribe -name
from_eu` in the US, and `residency check` on both.
