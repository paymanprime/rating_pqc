# Runbook: an upload is stuck in conversion

A supplier's upload goes to the quarantine bucket; the sandbox converts it
and reports back; the worker records the result (Stage 3 plan, "Uploads").
The supplier sees "being converted" until then. Two alarms say something is
stuck:

- `convert-dead-letters` (sandbox account, `sandbox-alarms` topic): an
  upload event failed in the converter three times.
- `convert-backlog` (sandbox account): an upload has waited more than 15
  minutes.
- `dead-letters-conversion-results` (application account, `ops` topic): a
  report the worker could not record five times.

A file the converter can read but will not accept is not an alarm: it is
recorded as `rejected` (too large, too many pages, a page too big to render,
an unknown type) or `needs-pdf` (Word and Excel), and the supplier is told.

## convert-dead-letters or convert-backlog

1. Look at the converter's log, `/pqr/convert` in the sandbox account, for
   the upload's key (`uploads/<supplier>/<artefact>`). Poppler's errors and
   the resource limits' kills (CPU, memory, file size) are logged with it.
2. **The service is down** (no tasks running, or tasks failing at start):
   `aws ecs describe-services --cluster sandbox --services convert` shows
   why. An image that will not pull is usually a digest the sandbox may not
   read: check the deploy's plan for the converter's image.
3. **One file crashes the converter** each time: that is a converter bug,
   because a hostile file must be rejected, not crash it. Keep the event (it
   names the key; nobody outside the sandbox can read the file), open an
   issue, and leave the message in the dead-letter queue until the fix is
   deployed. Never copy the file out of the quarantine bucket.
4. **Everything failed for a while** (S3 or SQS errors in the log), and the
   cause is gone: move the dead letters back with the sandbox account's
   credentials:
   ```sh
   aws sqs start-message-move-task --source-arn arn:aws:sqs:us-east-1:<sandbox>:convert-events-dlq
   ```

## dead-letters-conversion-results

1. The worker's log, `/pqr/worker`, shows the failure for the artefact
   (`converted` jobs). An unreadable report is logged and dropped, so a
   dead letter here means the worker could not reach the database to queue
   the job.
2. Once the database is reachable, move the messages back:
   ```sh
   aws sqs start-message-move-task --source-arn arn:aws:sqs:us-east-1:<app>:conversion-results-dlq
   ```
   Recording a report twice changes nothing: an upload leaves quarantine
   once.
