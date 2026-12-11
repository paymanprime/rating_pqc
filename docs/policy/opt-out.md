# Opt-out policy and review

**For the public** (shown on the scanner page): tell us a host name, a domain
or an address prefix and we stop scanning it. Requests apply within minutes
and always within one business day, before anyone checks them.

## How a request moves

1. The responder on any probe host validates the form and puts the request on
   the `optout-intake` queue. The requester sees a reference (`OPT-...`).
2. Every five minutes the publisher adds each valid scope to the deny list at
   once, unverified, signs the list with the `denylist-signing` key and
   publishes it. Probe hosts fetch it every five minutes.
3. Requests for a whole public suffix, an IPv4 prefix wider than /16 or an IPv6
   prefix wider than /32 are held for review instead (they could stop all
   measurement). The requester is told a person will review them within one
   business day.
4. An alarm fires if any request waits more than eight hours.

## Review (M, 09:00, 13:00 and 17:00 on business days)

- `denylist show` lists the entries; held requests are files under
  `denylist/held/` in the deny-list bucket.
- Answer each requester from `scanning@`.
- Approve a held request when the requester shows they control the scope:
  `denylist approve -ref OPT-... -reason "..." -by NAME` (applied as verified).
- Decline it otherwise: `denylist decline -ref OPT-... -reason "..." -by NAME`.
- Remove an entry only when it is plainly abusive (one person opting out a
  whole cloud provider): `denylist remove -type ... -value ... -reason "..." -by NAME`.
  Every removal and decision is recorded with its reason.
