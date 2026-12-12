# Runbook: a dispute clock is late

Disputes run on business-day clocks in US Eastern time, less US federal
holidays (computed by rule): acknowledgement within two business days of
opening, re-measurement within 24 hours of acknowledgement for an
observation, and a decision within ten business days of opening. An upheld
dispute cannot close until it is corrected. The hourly `dispute_late` job
mails `PQR_DISPUTE_ALERTS` (the security contact) when a clock runs out.

## "Acknowledgement overdue"

The signer acknowledges at `/staff/disputes/<id>`. Acknowledging an
observation dispute queues the re-measurement at once.

## "Re-measurement overdue"

The re-measurement needs two regions' probes to report. Check the probe
queues and the prober hosts (`docs/runbooks/monitoring.md`). The job
retries for up to 20 attempts; when the probes are back it completes, and
the supplier gets the recorded handshakes.

## "Decision overdue"

C decides at `/staff/disputes/<id>`: upheld, partly upheld or rejected,
with reasons. An observation dispute cannot be decided before it is
re-measured; an upheld one cannot close without a correction.

## After a correction

The correction re-scores the supplier for every buyer and mails each buyer
who saw the finding (`dispute_notice`). Buyers' webhooks receive
`dispute.updated` at each state.
