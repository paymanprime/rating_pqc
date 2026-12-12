# Stage 4 decisions

Where the build differs from the Stage 4 plan
(`pqc_rating_stage4_verified_evidence.tex`), or settles something it left
open, and why. The earlier stages' decisions still hold.

## Evidence

- **E3 verifiers use only endpoints we discovered or a buyer declared.** A
  CBOM or configuration export that names an endpoint we have never seen
  waits (up to 14 days) for monitoring to observe it, rather than being
  graded from the document alone.
- **A grade a verifier proposes that would move a buyer's band waits for the
  signer;** one that would not is applied, and 10% of applied grades are
  sampled for the signer's review. The signer confirms or declines; a
  declined grade goes back to the queue.
- **The CBOM schema validator is our own** (draft-07, the CycloneDX schemas
  embedded with their licence), because the Go module proxy is not
  reachable from the build and the dependency policy is the standard
  library plus `lib/pq`. `TestKeywordsCovered` fails if a schema uses a
  keyword the validator does not implement.
- **Office files are converted by LibreOffice in the sandbox,** with a fresh
  profile per file that refuses macros and link updates, under a 3 GiB
  address-space limit, and the resulting PDF takes the PDF path. The
  sandbox has no network.

## Regulator packs

- **The bundle is a deterministic zip:** the README, the signed manifest,
  then the files sorted by path, with a fixed modification time, so a pack
  rebuilt from the same data has the same bytes.
- **The manifest is signed by a Lambda function** in the private subnets
  with no route but to the KMS endpoint; the key's policy denies `kms:Sign`
  to every other principal. The worker cannot sign. KMS signs the external
  mu, computed by us; our mu was checked against OpenSSL's
  (`TestMuAgainstOpenSSL`), and the signature is verified before it is
  returned (on Go 1.27).
- **Packs are kept 400 days** in their own bucket, not the free check's
  30-day reports bucket.
- **A failed pack shows the buyer a plain reason** and never an AWS error.
- **The Python verifier needs `cryptography` 46 or later** for ML-DSA; CI
  pins 50.0.1 and signs the test pack with it (OpenSSL's ML-DSA), so the Go
  and Python verifiers are each checked against a signature they did not
  make.
- **The keys file is `pqr-export-keys/1`:** key ID `label:first 16 hex of
  SHA-256(public key)`, the DER SubjectPublicKeyInfo, the context string,
  and `current` or `retired`. Retired keys stay published.
- **Mappings and clause templates ship as drafts** ("awaiting counsel's
  approval"); the clause page says so on every clause until counsel's
  approval is recorded in the template's status.

## API, keys and webhooks

- **One set of operations, `buyer`,** is called by both the web application
  and the API, so they cannot disagree about a supplier.
- **A key acts as the owner who made it,** an analyst for a write key and a
  viewer for a read key, and stops working when that person leaves. The
  audit log records the key's identifier as the actor.
- **Rate limits reuse the token-bucket function** monitoring's dispatch
  uses (`pqr.take`): per key, per tenant, and bulk import's own bucket.
- **`GET /api/v1/exports/regulator-pack` queues a pack** when a write key
  asks for a date not yet built, and answers 202 with a `Location`; a read
  key gets 404 for a date nobody has asked for.
- **Webhook deliveries are queued in the transaction that made the change**
  (a rating, a triage class, a dispute's state, a published event), one per
  subscribed webhook, and sent by the worker through the probes' address
  guard, to port 443 only, with no redirects. Retries back off from 30
  seconds to two hours and stop after 24 hours.
- **Webhook secrets are shown once, in hex;** the HMAC key is the 32 bytes.
  The application cannot read a secret back; rotation copies the old secret
  in the database (`webhook_rotate`), and it keeps signing for 24 hours.
- **Any owner may revoke or rotate** a key or webhook another owner made.

## Single sign-on and passkeys

- **Signers already prove a hardware key at every sign-in:** the staff
  identity provider must assert `amr` `hwk` (Stage 3). Passkeys in the
  product are therefore required of owners (the plan's "administrators"),
  who must prove one in the session before any owner-only page or action.
  Every user may add passkeys.
- **WebAuthn is our own, standard library only:** ES256, EdDSA and RS256;
  attestation "none" (provenance is not what a passkey proves here); user
  verification required; counters must grow. The CBOR decoder is bounded
  and fuzzed.
- **SSO sign-in creates the session in the same database call** that
  provisions the user (`sso_provision`), which checks the connection's
  organisation and refuses an unverified email domain.
- **Domains are verified by a TXT record** at `_pqr-verify.<domain>`; a
  domain one tenant has verified cannot be verified by another.

## Validation

- **V3's second grader signs in like a signer but is confined to the blind
  view** (`PQR_STAFF_V3_GRADERS`; a hardware key at the identity provider
  as for signers); the database shows each grader only their own grades. The
  draw copies each item's original grade in as grader `queue`, so the
  report can compare the signer's original grades with the consultant's.
- **V5's pre-run under method 1.0 gives a median of 0.939** (the plan's
  0.941 was on the Stage 3 engine).
- **V6's harness uses a fresh browser context per load** within one Chrome
  per region and run, not a fresh Chrome: a context has its own cache,
  cookies and HSTS state.
- **W-01's OpenSSL configurations are run in staging** against the lab
  hosts, not in the lab workflow, until their expected groups are written
  down from a first staging run.
