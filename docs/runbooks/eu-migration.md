# Runbook: moving a tenant between the stacks

Stage 5 plan, "Migration". Used on 29 July for the existing European
tenants (US to EU), and later for any tenant whose home region changes. A
move has three steps; each is a one-off admin task in the source stack.

| Step | What happens |
|---|---|
| copy | The tenant's rows, and the supplier data released to it, are written to the destination in one transaction each side, then counted and checksummed table by table on both sides; a tenant-owned table that differs rolls the copy back. The tenant's flags in the source are turned off in the same transaction, so the source's workers stop acting for it. |
| switch | The directory names the new region and replicates; from then on the source redirects the tenant's requests and the destination serves them. Sessions, webhooks and the connector in the source end. |
| purge | Seven days after the switch, the tenant's rows in the source are deleted, suppliers no other tenant lists go with them, and its audit entries are redacted so the chain still verifies. Backups holding the rows expire on their 14-day schedule. |

## Before

- Agree a quiet hour with the tenant's owner and tell them: they sign in
  again at the new address; webhook receivers that allow-list our source
  addresses must add the EU stack's NAT addresses; a connector's client
  secret must be entered again in the new region (it is sealed per
  stack).
- The destination stack is live, replication is running
  (`admin residency check` clean on both), and the tenant's flags in the
  destination are as in the source after the copy (the copy brings them).

## Steps (US to EU)

1. **Copy.**
   `scripts/run-task.sh admin tenant move copy -tenant ID -to-secret <EU master secret ARN> -by A`.
   The EU database's address comes from `PQR_REPLICATION_PEER_HOST` (or
   `-to-host`); the US admin task may read only the EU instance's master
   secret. The output lists every table with its row count and "match",
   then the objects to copy between the regions' buckets.
2. **Copy the objects** it lists (reports, evidence files, exports) from
   the US buckets to the EU buckets with the same keys, for example
   `aws s3 cp s3://<us bucket>/<key> s3://<eu bucket>/<key>`, with
   credentials for the application account.
3. **Switch.** `scripts/run-task.sh admin tenant move switch -tenant ID`.
   It prints when the source's rows may be purged. Check: the tenant's
   portal URL on the US host redirects to `eu.<domain>`, and an API call
   with one of its keys to the US base URL answers 421 (X-08).
4. **Turn the tenant's features on in the EU** as they were, if the copy's
   flags were off: `admin-eu tenant flag -tenant ID -flag NAME -on ...`.
   The owner re-enters the connector's secret.
5. **Seven days later, purge.**
   `scripts/run-task.sh admin tenant move purge -tenant ID`. It refuses
   before the date, or if the directory does not name the destination.

## If something goes wrong

- **The copy fails or a table differs:** nothing changed in the source but
  the flags; nothing stays in the destination. Fix the cause (usually a
  row the destination already had for a shared supplier, which the copy
  keeps and reports) and run the copy again.
- **After the switch, the tenant must go back:** that is a move in the
  other direction, run from the destination (`admin-eu tenant move copy`,
  then `switch`). Do not purge the source first. The copy back keeps rows
  the source still has and reports them as kept, so compare its report with
  what changed since the first copy, then turn the tenant's flags on again
  in the source. The source's own purge refuses while the directory names
  the source.
- **Purge left something:** `TestMoveCoversEveryTable` lists every tenant
  table a move must handle; a table outside it is a bug.
