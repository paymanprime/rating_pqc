# Scanning conduct

Status: draft for counsel (decision due Monday 14 December, 17:00). No
third-party endpoint is contacted until counsel signs this off; until then the
hand check uses only our own endpoints, the lab, and design partners who agree
in writing (rule R-L1).

## Rules

1. **Observe only.** A probe completes a TLS handshake and closes the
   connection. It sends no application data, attempts no login and changes
   nothing on the target.
2. **Be slow at each target.** At most one new connection a second to any
   address and port. In R0, at most six handshakes per endpoint per check:
   three probes, each retried at most once from the second region.
3. **Be identifiable.** Every source address has forward-confirmed reverse DNS
   to a name that serves our probe description file (RFC 9511). The address
   list is published at `/ips.txt` and `/ips.json`. Any HTTP request we make
   (issuer-certificate fetches) carries a user agent that names us and our
   scanner page.
4. **Stop when asked.** An opt-out takes effect within one business day, in
   practice within minutes. While a complaint is under review, its scope is
   not probed.
5. **Stay in public space.** Private, loopback, link-local, carrier-grade NAT,
   multicast and reserved ranges are never probed, whatever DNS says
   (`probe/guard`).
6. **Fail closed.** If a probe host cannot confirm a deny list less than 24
   hours old, it probes nothing (`probe/denylist`).

## How we meet AWS's network-scanning guidelines

| Guideline | What AWS asks | Our control and its test |
|---|---|---|
| Observational | Do not create, change or delete anything; do not degrade the target | Handshake-only probes closed after the server's Finished; no application data (Stage 1 review; lab test) |
| Identifiable | Publish scan sources; offer a verifiable way to confirm activity is genuine | Forward-confirmed reverse DNS; RFC 9511 file on every name; `ips.json` grouped by request type (A-10, A-11) |
| Cooperative | Limit rates; offer an opt-out and honour it within a reasonable period | One connection a second per address and port; opt-out applied within minutes, one business day at most (A-13) |
| Confidential | Secure infrastructure and data handling | The Stage 0 security baseline; SOC 2 Type I planned for 2027; results written to a bucket probes cannot read |

## The policy risk, stated plainly

AWS's acceptable-use policy forbids probing or scanning without permission;
its scanning guidelines treat a completed handshake as observational and say
AWS may limit or block traffic that does not meet them. An enforcement action
against the probe account remains possible. It would stop measurement but
cannot touch customer data or the application, which live in another account.
