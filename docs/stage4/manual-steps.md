# Stage 4: what people must do

In order, against the plan's dates. The steps for Stages 0 to 3 come first.
Admin commands run as one-off tasks in the application account
(`scripts/run-task.sh admin ...`).

## Before the first Stage 4 apply

1. **Provider.** The export key uses KMS's `ML_DSA_65` key spec; `tofu init
   -upgrade` in `infra/app` must take a 6.x AWS provider that accepts it.
2. **Apply `infra/app`, then `infra/sandbox`.** This creates the export key,
   the exports bucket, the VPC endpoints, the signing service (once its
   image is built), the agent's service (once a model is configured), the
   public registry for the supplier's container, and turns on Office
   conversion in the sandbox.
3. **Secrets, set by hand:**
   - `model-api-key`: the chosen model API's key (after the bake-off, under
     zero-data-retention terms);
   - `pqr-app`: add `workos_api_key` when single sign-on goes live.
4. **config.json `stage4`:** the model (`api`, `url`, `name`), WorkOS's
   client ID, and, after the first build, `evidence_image` (the container's
   digest from the build summary).

## Counsel (by Friday 26 February)

5. **Clauses and mappings.** Counsel reviews `export/pack/clauses/*.json`
   and `export/pack/mappings/*.json`. On approval, change each `status` to
   begin `approved` (with the date and the approver), bump its version, and
   release. Until then, every clause is shown as a draft.

## Keys

6. **Publish the export key.** After apply, check `/export-keys.json` lists
   one `current` key, and put its key ID and public key in the method paper.
7. **Rotation** (yearly): create the next key (`stage4.export_key_label`),
   move the old one into `retired_export_keys` with its ARN, apply, and
   check both appear in `/export-keys.json`.

## Single sign-on

8. For each tenant going live: create the WorkOS organisation and
   connection, then `admin tenant sso -tenant ID -connection conn_...
   -organization org_... -groups '{"<IdP group>": "owner", ...}' -by WHO
   -reason WHY`. The tenant's owner adds and verifies their email domain at
   `/app/settings/sso`.
9. Owners add a passkey at `/app/passkeys` on first sign-in.

## W-01 (staging)

10. Run the supplier container against the lab hosts of configurations 1 to
    16 with a challenge issued from staging:
    `docker run --rm IMAGE prove -challenge ... -endpoint lab-NN.<lab domain>:443`.
    Record the group each reports and compare with the configuration's
    predicted group; keep the output in the release record.

## V3 (from 22 February)

11. `admin v3 draw -run v3-2027 -seed <published seed> -n 200`.
12. The consultant is added to the staff identity provider (hardware key
    required) and to `staff_sso.v3_graders` in `infra/config.json`
    (`PQR_STAFF_V3_GRADERS`); they grade at `/staff/v3` and can open nothing
    else. C grades only through the queue, as usual.
13. `admin v3 report -run v3-2027 -a queue -b signer:<consultant> -out s3:results-shadow/admin/v3.md`.
    Publish kappa with its interval; put sigma_r into `score.SigmaR10` as
    a new method version.

## V5 (22 February)

14. `admin v5 -out s3:results-shadow/admin/v5.md`. Below 100 monitored
    suppliers the synthetic set is added and labelled.

## V6

15. **Week of 1 February:** M collects free-check users' consent.
16. **Friday 12 February:** `admin v6 hosts -out hosts.txt`; run a check
    over them (`admin lab-check -hosts ...`); then
    `admin v6 freeze -checks <IDs> -monitored <the monitored check> -seed <S> -out frozen.json`,
    and publish the printed SHA-256 with the protocol.
17. **Wednesday 10 March, dry run:** `admin v6 run -frozen frozen.json -region us-east-1 -min-chrome <test build> -out dry.json`
    against the lab chains; record the run time.
18. **Monday 15 March from 00:00 UTC:** on a harness host in each of two
    regions, `admin v6 run -frozen frozen.json -region <region> -out <region>.json`.
    It refuses a Chrome older than 164. C and P on call from 19:30 Eastern on
    Sunday.
19. **Wednesday 17 March:** `admin v6 analyse -frozen frozen.json -results us.json,eu.json -out v6.md`;
    publish the file, the results and the harness code.

## V7 (8 to 12 March)

20. Build each tactic on our own domains; send the document flood (200
    uploads in an hour); check the restated criteria (`admin v7 -snapshot`
    on each supplier's snapshot before and after).

## Release (Thursday 25 March)

21. `admin cbom -endpoints <domain>:443,<scanner zone>:443 -version R2 -out our-cbom.json`;
    upload it to our own supplier file and check the verifier grades it E3
    against monitoring. Publish it with the method paper and our 31 answers.
22. Turn on per tenant: `evidence`, `handshake`, `exports`, `api`, `sso`,
    `method10`; and globally: `verifiers`, `signed_handshake`, `agent` (once
    W-07 passes), `office_conversion`.
