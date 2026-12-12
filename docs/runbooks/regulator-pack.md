# Runbook: a regulator pack fails or does not verify

A buyer asks for a pack at `/app/exports` (or the API); the worker builds
it, the signing service signs the manifest, and the bundle goes to the
exports bucket. The buyer sees "being built", then "ready" or "failed" with
a plain reason.

## "Packs cannot be signed just now"

The worker has no signing service (`PQR_EXPORT_SIGNER_FUNCTION` unset) or no
exports bucket. Check the app stack's `stage4` output: `packsigner` empty
means the image was not built or not deployed. Build and deploy, then ask
the buyer to request the pack again (a failed export is not retried).

## "The pack could not be built"

The worker log (`/pqr/worker`, message `export failed`) has the error.

- **`signing service: ...`**: the Lambda's log (`/aws/lambda/packsigner`).
  `SigningRefused` means the worker sent something that is not a canonical
  manifest: a bug, not an attack (only the worker may invoke). KMS errors:
  check the key is enabled and the key policy still names the `packsigner`
  role.
- **`sign: KMS's signature does not verify`**: KMS returned a signature
  over a different mu. Stop: do not publish packs. Check the key's public
  half against `/export-keys.json` and the method paper.
- **Typst errors**: the worker image's `/var/run/ko/typst`; the template is
  `export/pack/assets/pack.typ`.

## A buyer's regulator says the pack does not verify

1. Ask which verifier and which keys file they used. They need the keys
   file from `/export-keys.json` (it lists retired keys too).
2. Run both verifiers on the bundle they have:
   `pqr-verify -keys export-keys.json -zip pack.zip` and
   `python3 tools/verify_pack.py --keys export-keys.json pack.zip`.
3. A changed or added file, or a re-indented manifest, is the expected
   failure for a pack that was edited after download. Offer to build a new
   pack as of the same date: the bytes differ only in the generation time.
