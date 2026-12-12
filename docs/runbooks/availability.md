# Runbook: availability and freshness

Enterprise customers are promised 99.9% availability a month (A-1, X-10):
about 44 minutes down. Route 53 health checks call `/healthz/deep` on each
stack's front every 30 seconds from several regions; it answers 200 when
the web task can reach the database within two seconds. The month's
availability is the average of `HealthCheckPercentageHealthy` (namespace
`AWS/Route53`, us-east-1) over the month.

## Alarms: availability-us-fast, availability-us-slow (and -eu-)

The error budget is burning: an hour at 14.4 times the month's rate, or
six hours at six times. At that pace the month's budget is gone in about
two days, or five.

1. Is it everyone or one region's view? The health check's page in the
   Route 53 console shows each checker region. One region failing alone is
   usually the internet between it and us; note it and watch.
2. The front: NLB `front` healthy hosts; the web service's running tasks
   (a deploy rolling back shows in the service's events).
3. The database: RDS CPU, connections, storage (their own alarms), and
   whether a failover is in progress (events).
4. Tell Enterprise customers through the status page when it lasts more
   than 15 minutes; record the incident with its minutes of downtime.

## Alarm: availability-us-daily (and -eu-)

A day below 99.9%. No action at once; the incident review on Monday looks
at what used the budget.

## The month's figure (X-10)

On the 1st, for the month just ended: CloudWatch, metric
`HealthCheckPercentageHealthy` for each health check (stack output
`stage6.health_checks`), statistic Average, period 30 days. Record it in
the controls evidence and on the status page's Enterprise line.

## Alarm: freshness-below-99-5

Fewer than 99.5% of the endpoints we monitor were observed within 26
hours, for three hours (G-1, X-11). The worker reports
`ObservedWithin26hPercent`, `EndpointsMonitored` and `SuppliersMonitored`
hourly.

1. The probe queues: messages waiting and the age of the oldest (their own
   alarms), and `MonitorGroupsWaiting`.
2. A region's probes down: the probe account's ECS services in each probe
   region.
3. Many new endpoints at once (a large import) settle within a day; check
   `EndpointsMonitored` jumped.
4. If the fleet is short of capacity, raise the probe services' desired
   count (`infra/probe`); the fleet scales out without other change.

## Deploys

A deploy starts new web tasks before it drains the old ones (30 seconds'
deregistration; the task finishes its requests on SIGTERM), and rolls back
on failure. Deploys are not counted as downtime because they are not
downtime; if a deploy shows in the health check, treat it as an incident.
