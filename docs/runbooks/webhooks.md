# Runbook: webhook deliveries fail

Each event (rating.changed, triage.changed, dispute.updated,
event.published) is queued as one delivery per subscribed webhook and sent
by the worker. A delivery that is not answered with a 2xx is retried with
backoff from 30 seconds to two hours, for 24 hours, then marked failed. The
buyer's owner sees recent deliveries at `/app/settings/api`.

## A buyer reports missing deliveries

1. On their settings page, look at the delivery's status and last error.
   - `HTTP 4xx/5xx`: their receiver refused it. A 401 or 403 usually means
     they verify with the wrong secret: after a rotation the old secret
     signs for 24 hours, then only the new one.
   - `the address resolves to a network we do not send to`: their host name
     resolves to a private or special-purpose address. We never send there.
   - a TLS or connection error: their receiver is down or its certificate
     is not trusted.
2. If deliveries never appear at all, check the webhook subscribes to the
   event and is not turned off, and look in the worker log (`/pqr/worker`)
   for errors from `webhook_deliver` jobs.

## Many deliveries failing at once

If deliveries to many buyers fail together, suspect our side: the worker's
egress (NAT gateway), or DNS. Failed deliveries are not re-sent
automatically after 24 hours; once fixed, tell the affected buyers which
events to re-read through the API.
