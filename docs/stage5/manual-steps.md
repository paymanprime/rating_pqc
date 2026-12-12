# Stage 5: what people must do

In order, against the plan's dates. The steps for Stages 0 to 4 come first.
Admin commands run as one-off tasks: `scripts/run-task.sh admin ...` in the
US stack and `scripts/run-task.sh admin-eu ...` in the EU stack, with
credentials for the application (or staging) account. "Apply" means the
deploy workflow's apply, which runs the stacks in order: staging, staging
EU, sandbox, sandbox EU, app, EU, probe.

## April: method 1.1

1. **Deploy the method 1.1 code** (it ships off). Ratings stay on 1.0 until
   the global flags set the dates.
2. **Freeze the portfolio on Friday 30 April** (a database snapshot), and
   on 3 May run the back-test against it:
   `admin backtest -as-of 2027-04-30 -b 5000 -out s3:results-shadow/admin/backtest-11.md -notices s3:results-shadow/admin/notices-11.json`.
   X-03 passes when it exits 0 (no zone signed with a current algorithm
   lowers a score); keep the report and publish its table with the notice.
3. **MTC** (when the TLS code point and the first MTC CAs are published):
   set `stage5.mtc` in `infra/config.json` to the `PQR_MTC` value
   (`ext=<code point>;cas=<trust anchor ID>,...`) and `stage5.mtc_plan` to
   true, apply the probe and app stacks, and set the repository variables
   `PQR_MTC`, `PQR_MTC_OFFER` and `PQR_MTC_NONE` for the nightly X-05 run.
   Until then MTC detection is off and reported as not set.

## 1 June: notice, bounty

4. **Notice.** Set the dates (JSON timestamps):
   `admin flag set method11_notice '"2027-06-01T00:00:00Z"' -by A -reason "1.1 notice"` and
   `admin flag set method11_from '"2027-07-01T00:00:00Z"' -by A -reason "1.1 in force"`.
   Buyers see 1.1 previewed beside 1.0 from the first date; 1.1 is in force
   from the second. Then
   `admin method11 notify -in s3:results-shadow/admin/notices-11.json -by A`
   queues each buyer's list and the suppliers' letters (X-04).
5. **Bug bounty.** Open the private programme with the brief in
   `docs/policy/bug-bounty.md`; create the researchers' test tenants
   (`admin tenant create`, both regions once the EU stack is live). Set
   `PQR_SECURITY_CONTACT` if reports should not go to `security@<domain>`.
   If the fallback is taken, the site's `/security` page is the programme.

## 16 June: restore drill 1 (US)

6. Follow `docs/runbooks/restore-drill.md` for the US stack; keep its
   output (both checksum files, the compare's output and the times) as
   SOC-27's evidence (X-10).

## June: the EU stack in staging

7. **Before the first EU apply:**
   - `infra/org`: apply the region policy (eu-west-1 allowed; model calls
     outside our regions only through an EU inference profile).
   - Request Bedrock model access in eu-central-1 for the chosen model, and
     put its EU inference profile ID (`eu.anthropic.claude-...`) in
     `stage5.eu.model.name`. Leave it empty to run without the agent.
   - The staff sign-in and WorkOS client IDs for the EU
     (`stage5.eu.staff_client_id`, `stage5.eu.workos_client_id`).
8. **Apply.** The EU stacks (`staging-eu`, then production `eu`) create the
   VPC and the peering request to the US VPC, the database, keys, buckets,
   queues, SES identity and the repositories, and turn on registry
   replication. The US stack's next apply finds the active peering
   connection and adds its route and database rules; apply it again if the
   EU stack was applied after it.
9. **Reboot the US database** in a maintenance window: logical replication
   is a static parameter (`rds.logical_replication`), pending until reboot.
   The new EU database starts with it.
10. **Images.** Registry replication copies only images pushed after it is
    on. Run a build (push to main), then set `stage5.eu.applied` to true and
    apply: the EU services start on the replicated images, which the deploy
    verifies by signature, and the probe stack starts the EU prober on each
    probe host.
11. **Secrets, set by hand in the EU stack (eu-central-1):** `pqr-app` (a
    fresh application secret from `admin keys`, not the US one; add
    `workos_api_key` when single sign-on goes live there),
    `certspotter-api-key` and `staff-sso-client-secret`. The database role
    passwords are generated.
12. **SES.** Request production access for SES in eu-central-1 and check
    the DKIM and MAIL FROM records for `eu.<domain>` verify.
13. **Residency.** The migrate step set each stack's identity from
    `PQR_STACK` and created the replication role. Then:
    - `admin residency publish` and `admin-eu residency publish`;
    - `admin-eu residency subscribe -name from_us -copy` (copies the US
      observations and directory once, then follows);
    - `admin residency subscribe -name from_eu`;
    - `admin residency check` and `admin-eu residency check`: no violations.
    The subscribe commands connect as the other stack's replication role
    through `PQR_REPLICATION_PEER_HOST` and its secret, over TLS.
14. **X-07 and X-08 on staging.** Write an observation on each side and see
    it on the other; create a tenant in the EU and see its directory row in
    the US and no tenant row there; then request the EU tenant's portal
    page and an API call with its key from the US host (redirect, 421), and
    the reverse. Keep the outputs.
15. **Model check.** With credentials for the EU account, run the
    adversarial corpus against the EU profile before turning the global
    `agent` flag on there:
    `AWS_REGION=eu-central-1 PQR_MODEL_API=bedrock PQR_MODEL_NAME=<profile> go run ./cmd/agentcorpus -dir agent/corpus -out corpus-eu.json`.
    Any adversarial success keeps the flag off.

## 15 July: EU live for new tenants

16. Set `stage5.eu.live` true (the US stack names the EU address for
    redirects and the sign-in page) and, once replication has run a week,
    `stage5.defer_to_eu` true (the US skips hosts the EU probed in the last
    36 hours). Apply. New European tenants are created with
    `admin-eu tenant create`.

## 29 July: existing European tenants move

17. For each, in a quiet hour, following `docs/runbooks/eu-migration.md`:
    `admin tenant move copy -tenant ID -to DSN -by A`, then
    `admin tenant move switch -tenant ID`; seven days later,
    `admin tenant move purge -tenant ID`. Tell the tenant's owner beforehand
    that sessions end, webhooks must be re-pointed if they filter by source
    address, and a connector's client secret must be entered again.

## 31 July: SOC 2 as-of date

18. Export the evidence from the compliance platform and run
    `admin controls stale -as-of 2027-07-31 -evidence export.json` (X-06);
    nothing may be listed. `admin controls check` passes in CI.

## August: evidence analyst

19. Add the analyst's address to `staff_sso.analysts` in
    `infra/config.json` and to the staff identity provider's group; apply.
    The analyst grades the queue; their band-moving grades wait for a
    signer; 10% are graded again blind. The worker's Monday review mails
    the signer (`people.c`) on an alert. `docs/runbooks/double-grading.md`.

## September

20. **Connector pilot from 3 September**, general availability 24
    September: `docs/runbooks/connector.md`. Turn on the tenant's flag:
    `admin tenant flag -tenant ID -flag connector -on -by A -reason pilot`.
    X-09's count: after the first pass, the settings page's "read" equals
    the instance's own count of the vendor query.
21. **Restore drill 2 on 15 September**, and the EU stack's first:
    `docs/runbooks/restore-drill.md`, with `admin-eu`.
22. **Exit review on 30 September**: every row of `acceptance.md` with its
    evidence.

## Standing

- The weekly Chrome check (`standing.yml`, Mondays) fails when Chrome
  changes what it does with a dated rule's chain: review the rule in the
  profiles before the change reaches a rating, then record the new outcome
  in `internal/tools/validation/dated_expect.json`.
- `TestSecurityTxtExpiry` fails 60 days before `security.txt` expires:
  review the disclosure policy and move the date.
