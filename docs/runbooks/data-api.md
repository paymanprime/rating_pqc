# Runbook: the data API for platforms

Rating and risk platforms read suppliers' graded evidence and observations
under `/data/v1/` (specification at `/data/v1/openapi.json`). A supplier
licenses a platform in its portal (Who sees what): all its graded evidence
and the observations of its public and declared endpoints, or chosen
documents and the grades that rely on them. It revokes there too; the
platform's next request no longer sees it, and the revocations feed tells
the platform what to delete within 30 days (the licence).

Each request runs in a transaction as the database role `pqr_platform`
with the platform set for that transaction only. The role reads chosen
columns of a few tables, and the policies of migration 0014 decide which
rows: nothing a buyer wrote is among them.

## Registering a platform

Once the licence is signed (counsel's template, `docs/legal/`):

1. Create the platform's customer and subscription in Stripe on the meter
   named in `infra/config.json` (`stage6.stripe_meter_event`).
2. `scripts/run-task.sh admin platform add -name "RatingCo" -customer
   cus_... -about "What suppliers read before licensing it" -by YOU`
   in each stack the platform needs (US, EU). It prints the platform's ID.
3. `scripts/run-task.sh admin platform key -platform ID -by YOU` prints a
   key once. Send it to the platform's named contact through the secure
   channel in the licence; never by email.
4. Suppliers now see the platform in their portal.

Rotation: make a second key (a platform has at most two live keys), let
the platform switch, then `admin platform revoke-key -key ID` the old one.
A suspected leak: revoke at once; the key stops on the next request.

Ending a licence: `admin platform disable -platform ID`. Its keys stop and
its grants cover nothing.

## Metering and billing

Each successful request is one row in `pqr.platform_usage`, keyed by the
platform's `Idempotency-Key` (or one we make): a retry is counted once.
Every hour the worker cuts each platform's new rows into a batch and sends
it to Stripe as one meter event whose identifier is the batch's ID. Stripe
refuses an identifier it has seen in 24 hours, so a batch sent twice
(a crash between sending and marking) is billed once.

### Alarm: meter-batch-unsent

A batch has not reached Stripe for 12 hours. Fix it within the next 12:
after 24 hours a resend of a batch that did reach Stripe would be billed
twice.

1. The worker's log names the batch and the error
   (`platform: a usage batch was not sent`).
   - `the platform has no Stripe customer`: set it (as the owner, in
     `pqr.platform.stripe_customer`) and run again.
   - `no meter configured`: the secret has no `stripe_api_key`, or
     `PQR_STRIPE_METER_EVENT` is empty.
   - HTTP 401 or 403 from Stripe: the restricted key was rolled or lacks
     the meter events permission.
2. `scripts/run-task.sh admin meter run` cuts and sends now.

### Monthly reconciliation (D-2)

On the 2nd of each month: `scripts/run-task.sh admin meter reconcile
-month YYYY-MM` (the month just ended). It compares each platform's total
of records with Stripe's meter summaries for the month, by the time each
batch was cut. Every line must say `true`.

A difference is one of:

- a batch still unsent (UNSENT > 0): send it (`admin meter run`); Stripe
  accepts events up to 35 days old;
- Stripe holds more than we do: a batch was resent more than 24 hours
  after it first reached Stripe. Find it (`SELECT id, records, attempts,
  last_error FROM pqr.platform_usage_batch WHERE attempts > 1`) and cancel
  the duplicate with a meter event adjustment in Stripe's dashboard;
- Stripe holds less: a batch was marked sent that Stripe never took.
  Send its records again under a new identifier, with a note in the ticket.

Record the result in the controls evidence for the month.

## A supplier asks who reads its data

Its portal lists every licence and when it was revoked. Our side: its
grants are in `pqr.platform_grant`, and each grant and revocation is in
the platform chain of the audit log (`platform.grant`, `platform.revoke`).
