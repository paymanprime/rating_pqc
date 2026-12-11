# Runbook: a complaint about scanning, or a block

Target: answer within four business hours; an AWS Trust & Safety notice within 24 hours.

1. Apply an opt-out for the complainant's scope first:
   `denylist approve`, or add it by hand from the app account and record the
   complaint reference.
2. Find what we sent from the job logs: which addresses, which probes, when, how many connections.
3. Reply from `scanning@` (or to AWS from the account's security contact) with
   what we sent, when, from which address and why, our rate limits, the opt-out
   applied, and the table in `docs/policy/scanning-conduct.md`.
4. Check the rate limits held; if not, stop the prober (Stage 1) and open an incident.
5. Record the complaint and the reply (control CC7.4).
