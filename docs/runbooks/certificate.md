# Runbook: the scanner certificate

Alarm `scanner-certificate-14-days`. The daily `certrenew` task renews when
fewer than 30 days remain.

1. Read `/pqr/certrenew` logs. Typical causes: the Route 53 change was
   refused (the task may only write `_acme-challenge` TXT records), or Let's
   Encrypt rate limits.
2. The task refuses to install a chain that fails our own check (P-384 leaf,
   all names, no P-256 CA key). If that fires, the CA's chain changed: stop and
   look before anything else.
3. After a renewal, responders reload within the hour. Check with
   `go run ./cmd/selfcheck -host <name>`.
