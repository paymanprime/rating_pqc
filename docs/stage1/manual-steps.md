# Stage 1: what people must do

In order. Stage 0's steps (`docs/stage0/manual-steps.md`) come first: the
accounts, state, email in production, the certificate-search account and the
probe hosts.

## Before the first Stage 1 apply

1. **Turnstile.** M creates a Turnstile widget for the product domain in
   Cloudflare (managed mode). Put its **site key** in `infra/config.json`
   (`turnstile_site_key`; the value committed is Cloudflare's always-pass
   test key) and keep the **secret** for step 3.
2. **Certificate-search plan.** Move the SSLMate account to the large plan
   (1,000 whole-domain and 10,000 single-host queries an hour) before the
   load test. The key stays in the Stage 0 secret `certspotter-api-key`.
3. **Application secret.** After the app stack's first Stage 1 apply, P and
   C together set the value of `pqr-app`:
   ```sh
   admin keys > app-secret.json        # fresh token and CSRF keys
   # edit: set turnstile_secret; remove certspotter_api_key (read from its own secret)
   aws secretsmanager put-secret-value --secret-id pqr-app --secret-string file://app-secret.json
   shred -u app-secret.json
   ```
   The token key must not change once checks exist: it derives every status
   and report link.
4. **Probe VPC ranges.** If the probe VPCs' ranges change, update
   `probe_vpc_cidrs` in `infra/config.json`.

## The first deploy

5. Merge, approve the build and the deploy. The deploy plans both stacks
   with the new image digests (web, worker, admin, prober, lab).
6. The first web and worker tasks apply migrations 0001 and 0002 in their
   init container. Check: `admin flag list` (run as a one-off task of the
   admin task definition) shows four flags, `free_check_public` false.
7. The lab host starts, generates its PKI and publishes
   `results/lab/anchors.pem`. Turn the lab root store on for lab checks:
   `admin flag set lab_rootstore true -by P -reason "lab and canary"`.
8. The site certificate: run the `sitecert` scheduled task once by hand (or
   wait for 03:41 UTC); the web tasks reload it within the hour. Then
   `go run ./cmd/selfcheck -host <domain> -headers` (T-16).
9. The canary runs hourly from then on; the deploy also runs it and rolls
   back on failure.

## Launch week

10. **Preview.** `admin flag set preview_allowlist '["bank.example"]' -by M -reason "preview invitations"`.
11. **Hand check (Tuesday).** C and M choose the 200 endpoints (strata in the
    plan), then:
    ```sh
    admin lab-check -email c@<domain> -hosts h1,h2,...        # prints the check ID
    admin handcheck sheet -check ID > sheet.csv                # to the second reader
    admin handcheck compare -check ID -sheet completed.csv     # exit 1 blocks the launch
    ```
    Run them as one-off tasks of the admin task definition (the database is
    private); the second reader runs the `openssl` commands on a probe host
    through Session Manager, never from a laptop.
12. **Load test (Wednesday or Thursday).** Run `admin loadtest replay -suffix
    load.<lab domain>` as a one-off task, add a wildcard record
    `*.load.<lab domain>` pointing at the lab host, set the workers'
    `PQR_CT_BASE_URL` to the replay task's address, then `admin loadtest run
    -checks 10 -domains 50 -within 10m -suffix load.<lab domain> -email
    p@<domain>`. Remove `PQR_CT_BASE_URL` afterwards. One more check of five
    of our own and consenting domains against the real service.
13. **Go/no-go (Thursday 16:00)** needs every acceptance test
    (`docs/stage1/acceptance.md`), counsel's sign-off on the terms, privacy
    notice, wording and conduct (the pages under `web/site/templates` are
    drafts), email in production, the large plan active, six green canary
    hours, the on-call rota, and no open severity-1 or -2 defect.
14. **Launch (Friday 09:00).** `docs/runbooks/launch-day.md`.
