# Runbook: monitoring is not running

Monitoring (Stage 3 plan, "Monitoring") plans each endpoint's jobs a day
ahead, sends them to the probe hosts' queues in three regions as they fall
due, and records each result object. A class change seen by two regions is
re-probed, and confirmed before any rating moves.

## monitor-send-failures-15m

Groups could not be sent to a region's queue for 15 minutes. They stay
planned, and expire at the end of their day.

1. The worker's log, `/pqr/worker`, has `monitor groups not sent; they stay
   planned` with the error. The region is in the queue URL.
2. **Access denied:** the worker's role or the queue's policy changed. Check
   the last apply of the app stack.
3. **A region's queue is missing or unreachable:** look at that region's
   probe stack. While one region is down, the other two still form a
   majority; nothing is lost but that region's observations for the day.
4. When it clears, the dispatcher sends what is still due. Expired jobs are
   not sent again; the next day's plan covers the endpoint.

## Nothing is being observed

1. `MonitorGroupsSent` (namespace `PQR/FreeCheck`) is zero while partners
   have monitoring on: the planner or the dispatcher is not running. The
   worker's log has `monitoring planned` once a day with the number of
   jobs; none means the planning job failed, and the job queue's errors say
   why.
2. Groups are sent but no observations arrive: the probe hosts' log
   (`/pqr/prober` in the probe account) shows each group. A probe host that
   stopped on a stale deny list says so (`docs/runbooks/denylist-stale.md`).
3. Results arrive in `results/monitor/<region>/...` but are not recorded:
   the results bucket's notification must include `results/monitor/`; the
   worker's log shows ingest errors per key.

## A rating moved and a buyer asks why

Every rating names its snapshot. `admin ratings recompute -rating ID`
reproduces it bit for bit, and the snapshot holds each endpoint's majority
observation. A class change is confirmed only after re-probes from the two
other regions, so a single region's view never moves a rating.
