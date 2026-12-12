# Private bug bounty: scope and rules

Stage 5 plan, "Operations, private bug bounty"; control SOC-22. Owner: P.
This is the brief the platform shows invited researchers, and the rules
triage works to. The public disclosure page (`/security` on the site, and
`/.well-known/security.txt`) is the route for everyone else, and is what
remains if the fallback below is taken.

## Programme

| | |
|---|---|
| Opens | Tuesday 1 June 2027 |
| Platform | A managed private-programme platform, chosen in May |
| Researchers | About 30, invited; more only after the first quarter's review |
| Bounty pool | $10,000 for June to September; platform fee budgeted at $30,000 a year |
| Fallback | If the fee cannot be justified in May, a vulnerability disclosure programme opens instead (no rewards), and the bounty moves to Stage 6. SOC-22 accepts either. |

## In scope

The scope is narrower than the March 2027 penetration test's.

The US stack serves the site, the portal (`/app`), the supplier portal
(`/portal`) and the API (`/api`) on `<domain>`; the EU stack serves the same
paths on `eu.<domain>`.

| Asset | Paths | Notes |
|---|---|---|
| Customer portal and API, US and EU | `/app/...`, `/api/...` | Test tenants only (below). A request for a tenant in the other region is answered with 421 or a redirect; that is not a finding. |
| Supplier portal and uploads | `/portal/...` | Uploads are scanned, converted in a sandbox, and served as images; a way out of the sandbox is critical. |
| Evidence container and challenge service | `/portal/evidence/...`, `/app/suppliers/{id}/challenges` | Includes the signed evidence packs and their verification. |
| Webhooks | `/app/settings/api/webhooks`, and deliveries to a receiver the researcher controls | Signature, replay, and SSRF through the webhook URL. |
| Connector credentials store | `/app/settings/connector` | ServiceNow client secrets, sealed per tenant and region. A way to read another tenant's secret, or one in clear, is critical. |
| The free check | `/`, `/check`, `/verify/...`, `/r/...` | Turnstile and the daily limits are in scope only if bypassed without a farm of addresses. |

## Out of scope

- The probe fleet's outbound scanning, its hosts and its queues. The
  scanners only connect to public endpoints, identify themselves
  (`/.well-known/probing.txt`) and honour opt-outs.
- Anything that belongs to a customer or a supplier, including every
  endpoint we rate. No test may be aimed at a supplier through us, for
  example by adding a supplier's domain to cause probes, or by sending
  letters, campaigns or challenges to real addresses.
- The staff portal's sign-in provider, AWS itself, Cloudflare, WorkOS,
  ServiceNow and other third parties. Report those to their owners.
- Denial of service, volumetric testing, spam, social engineering and
  physical attacks.
- Scanner output without a demonstrated impact; missing headers without an
  exploit; self-XSS; clickjacking of pages with no state-changing action;
  rate limits that only slow a researcher; software versions.

## Accounts and rules

- Each researcher gets two test tenants (one per region), an owner and a
  viewer in each, and a supplier login. The tenants are named
  `bounty-<handle>-us` and `bounty-<handle>-eu`, have the `connector` flag,
  and point at a ServiceNow developer instance with a dummy secret.
- Cross-tenant access is tested only between a researcher's own tenants. A
  researcher who reaches any other tenant's data stops, reports, and keeps
  nothing.
- No more than 5 requests a second; uploads no larger than the documented
  limits; no automated account creation.
- Findings stay confidential until fixed, and for at most 90 days.

## Severity and timing

Rewards follow the platform's severity scale (CVSS-based). Our own targets:

| Severity | Examples here | Triage | Fix |
|---|---|---|---|
| Critical | Another tenant's data or secrets; data crossing regions; signing a rating or evidence pack; sandbox escape; staff access without staff sign-in | 1 business day | 7 days |
| High | Changing another tenant's records without reading them; stored XSS in the portal; SSRF reaching internal addresses | 2 business days | 30 days |
| Medium | CSRF on a state-changing action; information disclosure about our own systems | 5 business days | 90 days |
| Low | Hardening | 10 business days | Next release |

These are SOC-22's patch SLAs. A critical finding near a release is fixed
first and the release waits (plan, risk register). Every finding becomes an
issue labelled `bounty` and `soc22`, and the quarterly SOC-22 evidence is the
platform's export of reports, triage times and fixes (see
`compliance/controls`, `admin controls stale`).

## Triage

1. The platform's triage confirms reproduction. We confirm within the target
   above, in the platform.
2. If tenant data may have been reached, run
   `docs/runbooks/complaint.md`'s data-incident steps; for data across
   regions, `docs/runbooks/residency.md`.
3. The fix ships through the normal pipeline; the finding's test goes into
   the suite before the reward is paid.
4. The researcher retests; the report is closed and, with consent, credited.

## Review

The policy and the `Expires` date in `web/site/security.go` are reviewed
together each year; `TestSecurityTxtExpiry` fails 60 days before it lapses.
