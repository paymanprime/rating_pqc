# Stage 6: what people must do

In order, against the plan's dates (1 October 2027 to 31 March 2028). The
steps for Stages 0 to 5 come first. Admin commands run as one-off tasks:
`scripts/run-task.sh admin ...` in the US stack and
`scripts/run-task.sh admin-eu ...` in the EU stack. "Apply" means the
deploy workflow's apply (staging, staging EU, sandbox, sandbox EU, app,
EU, probe).

## Before 1 October: toolchain and keys

1. **Go.** Move production to Go 1.29 when it ships (expected August 2027)
   and by 1 October at the latest: the `go-version` in every workflow and
   `go.mod`'s `go` line. Go 1.27, the Stage 5 toolchain, loses security
   support then. Add Go 1.30 to CI from its first release candidate; move
   production by mid-March.
2. **Apply** the Stage 6 infrastructure. It creates, in both stacks, the
   Ed25519 audit keys (`stage6.audit_key_label`,
   `stage6.eu_audit_key_label`), the signing service's access to them,
   the worker's access to customers' buckets under `pqr-audit/`, the
   alarms, the public registry `pqr-onprem`, and Route 53 health checks on
   both fronts.
3. **Deploy.** Migrations 0011 to 0016 run on deploy (expand-only). The
   first hourly checkpoint signs every chain head and the closed Stage 3
   log's head; check with `admin audit check` (every chain verifies) and
   the audit page (a checkpoint within the hour).
4. **Publish.** `/export-keys.json` now lists the Ed25519 audit keys
   beside the ML-DSA keys; the published verifier (`cmd/pqr-audit-verify`)
   goes in the release notes with its checksum.

## October: Enterprise tier

5. **Enterprise flags.** For each Enterprise customer, as the contract
   says: `admin tenant flag -tenant ID -flag profiles -on -by WHO -reason
   "Enterprise contract"`, and the same for `dsync`, `audit_export` and
   `onprem`.
6. **Profiles workshop.** With the first Enterprise customer: a custom
   profile made, previewed, and approved by their second owner (X-01 in
   production).

## 15 November: directory sync beta (X-02)

7. **WorkOS.** In the WorkOS dashboard, turn on Directory Sync for the
   environment; the existing API key (`workos_api_key` in `pqr-app`) reads
   events. Confirm `dsync-poll-stopped` stays quiet after the deploy.
8. **Okta and Entra test tenants.** Connect each to a test tenant's
   organisation at WorkOS (Admin Portal), link it on the tenant's
   Directory sync page, map groups, and run X-02: create a user, move them
   between groups, suspend them (their sessions end; their personal key is
   revoked; a service key survives), delete a group, delete the directory.
   Time each step from the provider's change to the role on the users
   page: each within 5 minutes. Keep the timings and the audit chain's
   `dsync.*` records as evidence.
9. **First customer.** Link their directory only after their owners have
   mapped an owner group and a second owner has approved it.

## The data API (October to February)

10. **Licence.** Counsel's licence and supplier grant terms signed with the
    first platform in October.
11. **Stripe.** Create a meter (event name, sum of `value`, customer
    mapping `stripe_customer_id`), a restricted key with meter events
    write and meters read, and put the key in `pqr-app` as
    `stripe_api_key`; set `stage6.stripe_meter_event` and
    `stage6.stripe_meter_id`; apply. Until the pilot, use test mode.
12. **Register the platform** in each stack it needs
    (`docs/runbooks/data-api.md`, "Registering a platform"), and send its
    key through the licence's secure channel.
13. **Pilot from Tuesday 1 February.** Watch `meter-batch-unsent`.
14. **2 March: reconcile February** (X-05):
    `admin meter reconcile -month 2028-02` exits 0. Keep the output.

## The on-premises verifier (November to March)

15. **Release the bundle.** CI pushes and signs `pqr-onprem`; put its
    digest in `stage6.onprem_image` and apply. Publish `pqr.pub` (the
    image key's public half) beside the bundle's instructions.
16. **C's operator tests**: an outbound proxy, a private certificate
    authority, IPv6 only, servers that need a particular name. Record each.
17. **The beta customer's first upload** (X-06), with their security
    team reading the log first.

## SOC 2 Type II (S-1, X-07)

18. **Weekly from 1 September**: export from the compliance platform the
    window's instances (`[{"control", "at", "ok"}]`), event members
    (`[{"control", "id", "at", "done"}]`) and the federal holidays
    (`["YYYY-MM-DD", ...]`) as JSON, then
    `admin controls period -from 2027-09-01 -to <today> -instances i.json -events e.json -holidays h.json`.
    Findings go to the Monday review; each is fixed and recorded with its
    cause.
19. **3 January**: the same over the whole window, to 31 December. No
    findings, or each explained to the auditor before fieldwork (10 to 28
    January). Report due by 29 February; bridge letters after.

## Drills, penetration test, availability

20. **Restore drill 3** on 15 December and **drill 4** on 15 March, both
    regions (`docs/runbooks/restore-drill.md`); X-08.
21. **Penetration test**, 14 February to 3 March, scope in the plan
    ("Second penetration test"): directory sync, the audit log and its
    verifier, the data API, offline uploads, custom profiles. Fix critical
    and high findings and retest from 13 to 24 March (X-09).
22. **Availability** (X-10): on the 1st of February, March and April,
    record each front's month (`docs/runbooks/availability.md`) and put
    the Enterprise line on the status page.
23. **Freshness** (X-11): at exit, `ObservedWithin26hPercent` at or above
    99.5 with `SuppliersMonitored` about 4,000.

## Contingent: method 1.2

24. If Chrome's quantum-resistant root store launches, NIST revises its
    deprecation timeline, or the FAR rule under EO 14412 is proposed or
    final: the Stage 4 rules apply (back-test, 30 days' notice, letters).
    None of these changes is built yet.
