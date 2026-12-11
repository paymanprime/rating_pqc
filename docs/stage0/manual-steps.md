# Stage 0: the steps only people can do

The code in this repository describes every account, policy, key, bucket,
queue, host and alarm of Stage 0. Some steps cannot be done from code: buying
things, proving who you are, waiting on AWS or counsel, and the first apply
that creates the place where all later state lives. This is the order to do
them in. Times follow the Stage 0 plan (Thursday 10 to Monday 14 December).

Owners: **P** platform, **C** cryptography, **M** market and legal.

## A. Before any infrastructure (Thursday morning)

| Step | Owner | What | Evidence |
|---|---|---|---|
| A1 | M | Register the product domain. Replace `pqr.example` everywhere it appears in `infra/config.json` and `deploy/scanner/scanner.json` (`pqr.example` is reserved for documentation, so nothing can go live under it by mistake). | Registrar receipt |
| A2 | M | Order six hardware security keys (two per person). Until they arrive, use platform authenticators (fingerprint or PIN): both are WebAuthn. | Order |
| A3 | M, P | Password manager with hardware-key sign-in; a shared vault for the management root password and recovery codes; a group alias for the root email that reaches P and M. | Settings export |
| A4 | M | Mailboxes `scanning@`, `abuse@`, `security@`, `privacy@`, `dmarc-reports@`, each reaching two people, at the team's mail provider. Put the provider's MX and SPF include in `infra/config.json` (`contacts`). | Test mail to each (A-14) |
| A5 | M | Cert Spotter account on the Medium plan; generate an API key (it goes into Secrets Manager in step D4). Move to Large at 09:00 on Wednesday 16 December. | Plan confirmation |
| A6 | M | Engage counsel and send the brief in `docs/legal/counsel-brief.md` by Friday 12:00. | Engagement letter (A-22) |
| A7 | P | Request an Elastic IP quota of eight in us-east-1, us-west-2 and eu-central-1 (Service Quotas, "EC2-VPC Elastic IPs"). Fallback at Friday 12:00: five per region; set `address_count = 5` in `infra/probe/main.tf` and publish ten. | Quota request IDs |

## B. Bootstrap (Thursday afternoon, P, one-hour Admin session in the management account)

1. Create the AWS organisation's management account if it does not exist, sign in as root once, register two hardware keys as root MFA, store the generated password in the shared vault, and never use root again.
2. Enable IAM Identity Center (its own directory) in us-east-1.
3. Find the repository's immutable IDs and put them in `infra/config.json` (`github.owner_id`, `github.repo_id`):
   `gh api repos/paymanprime/rating_pqc --jq '{owner_id: .owner.id, repo_id: .id}'`
   If GitHub still issues the legacy subject format for this repository, set `github.subject_format` to `legacy`. Test A-06 shows which is right.
4. `cd infra/bootstrap && tofu init && tofu apply` (local state, unencrypted, on the laptop; it holds no secrets).
5. Rename `backend.tf.after-first-apply` to `backend.tf`, run `tofu init -migrate-state -backend-config=../backend.hcl`, confirm, then delete the `fallback` block and run `tofu apply` again. Delete the local state file.

## C. Organisation and accounts (Thursday evening)

1. In GitHub: create the environment `production`, add the reviewers (anyone other than the author approves), and set the repository variable `AWS_READY` to `true`. Put the management account ID in `infra/config.json`.
2. Merge a change to `infra/org/` (or run the deploy by hand the first time with the Admin session): this creates the organisation, the units, the three member accounts, the guardrail policies, root-access management, Identity Center users and permission sets, budgets and contacts.
3. Copy the `account_ids` output into `infra/config.json`, then apply `infra/bootstrap` again: it creates the CI roles in each member account.
4. In Identity Center settings: require MFA at every sign-in, allow only security keys and built-in authenticators, block users without a registered device. Each person registers two keys. Export the settings as evidence (A-02).
5. Delete root credentials from the three member accounts (IAM, Root access management, in the console of the management account); confirm A-01.

## D. Security account, then the second phase (Friday)

1. Apply `infra/security`. Then set `security_delegated` to `true` in `infra/config.json` and apply `infra/org` then `infra/security` again: this delegates threat detection and the access analyser, creates the organisation trail, and turns on auto-enable for every account.
2. Apply `infra/probe`. Copy its `scan_zone_name_servers` output into `infra/config.json`. Set the product domain's name servers at the registrar to the app stack's `product_zone_name_servers` (after step 3).
3. Apply `infra/app`. It creates the product zone, the delegation of the scanner zone, the email identity and its DKIM, MAIL FROM, DMARC and TLS-RPT records, queues, buckets, keys, the registry and the schedules.
4. Put the certificate-search key into the secret (M and P together, so neither sees it alone): `aws secretsmanager put-secret-value --secret-id certspotter-api-key --secret-string ...` in the app account.
5. When SES shows the domain verified, file the production-access request with the text in `docs/email/ses-production-access.txt` (M). Open the fallback mail provider account and verify the domain there too.
6. Run the `refresh-pins` workflow once to pin the base image digest and AMIs; review and merge its pull request.

## E. First release (Friday evening to Saturday)

1. Merge to `main`: the `build` job (approval) builds, signs and pushes the five images; the `deploy` workflow plans the app and probe stacks with their digests and, after approval, verifies the signatures and applies.
2. `denylist pubkey` (app account, Operator) prints the deny-list public key; commit it where the Stage 1 prober embeds it.
3. Run the certificate-search smoke job on 50 registrable domains from M's target list (A-16).

## F. Exit (Monday 14 December, 16:00)

Run every acceptance test in `docs/stage0/acceptance.md` (by someone other than the builder), store the outputs with `scripts/evidence.sh`, and record the decision. Third-party scanning waits for counsel's written decision on the scanning conduct (R-L1).
