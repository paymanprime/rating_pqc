# Runbook: the risk-platform connector (ServiceNow)

Stage 5 plan, "Connector"; I-1, X-09. Each hour the worker runs one pass per
enabled connector (job `connector_sync`): it reads the buyer's whole vendor
list, matches vendors to suppliers by website domain, and writes one score
record per matched vendor and one issue per open action, closing issues
whose action is done. It writes only records it made (marked with the
connector's source name), finds before it creates, and so never writes a
record twice. The owner sees the state at `/app/settings/connector`.

## Turning it on for a buyer

1. The buyer's ServiceNow administrator makes an OAuth client
   (client-credentials grant) whose user can read the vendor table and
   write the score and issue tables, and nothing else.
2. `scripts/run-task.sh admin tenant flag -tenant ID -flag connector -on -by A -reason "connector pilot"`
   (`admin-eu` for an EU tenant).
3. The owner fills in the settings page (instance address, client ID and
   secret, tables and fields; the defaults are ServiceNow Third-party Risk
   Management's) and runs a pass.
4. **X-09's count:** the page's "Vendors read" equals the instance's own
   count of the vendor query (`X-Total-Count`). If "read" is lower, the
   instance's access controls hide records from the connector's user: the
   buyer fixes the role, not us.

## A buyer reports a problem

Look at the settings page's last pass and error first.

- **"refused by your instance" vendors:** the instance answered 4xx for
  that vendor's records (a required field, a business rule, a permission).
  The vendor is parked; others carry on. The buyer fixes it there and
  chooses "Try again".
- **The last pass failed with 401:** the client secret was rotated or the
  client revoked. The connector fetches one fresh token on a 401, then
  stops. The owner enters the new secret.
- **429s:** the instance's rate limit. The connector waits for
  `Retry-After` and spreads a pass so it uses at most half of the hourly
  limit the instance announces (`X-RateLimit-Limit`).
- **Vendors not matched:** their website is on no supplier's domain on the
  buyer's list, or on more than one. They wait under "Vendors to match".
- **Duplicates on the instance:** records we did not make (another source
  name) are not ours. Two of ours for one vendor would be a bug: collect
  both records' `sys_id` and the connector's ID.

## Stopping

- One buyer: the owner's "Turn off", or `admin tenant flag ... -flag connector -off`.
- Everyone, at once (a bug writing wrong data): `admin flag set connectors false -by A -reason WHY`
  in each stack. Settings are kept; the page tells owners connectors are
  paused. Turn it back on with `true`.

## After a tenant move

The client secret is sealed under the source stack's key and does not open
in the destination; the move turns the connector off. The owner enters the
secret again in the new region and turns it on.
