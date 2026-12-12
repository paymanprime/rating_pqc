# Runbook: the on-premises verifier

For endpoints our probes cannot reach. A buyer with the Enterprise feature
(`onprem`) asks for a batch for a supplier on its list (Verify on premises
in the app), or a supplier asks for one for its own endpoints (the portal).
A batch holds 1 to 5 challenges per endpoint, for at most 500 endpoints;
the operator runs it within 14 days and uploads within seven more.

1. The web service draws the challenges and stores the batch
   (`pqr.offline_batch`, state `signing`) and its challenges
   (`pqr.offline_challenge`).
2. The worker signs it with the export key through the signing service,
   under the purpose `offline-batch/1` (job `offline_sign`, within a
   minute; the hourly pass catches anything missed). State `issued`.
3. The operator downloads the batch, its signature and `/export-keys.json`,
   verifies the bundle image offline (`cosign verify --key pqr.pub
   --offline --local-image`), and runs `pqr-onprem run`. The bundle refuses
   a batch whose signature fails or whose run window has closed.
4. The operator uploads the run log. The check runs in one transaction:
   the chain from the batch, every challenge accounted for once under its
   own endpoint, then each handshake with Stage 4's checker, spending its
   challenge. Any failure refuses the whole upload and spends nothing; the
   reason is kept on the batch (`refusals`, `last_refusal`) and shown.
5. Accepted: one `handshake_evidence` row per endpoint (checker
   `e4tls-offline/1`), at the worst group any attempt negotiated, E4 for a
   buyer's run and E3 for a supplier's. Only E4 stands in for an
   observation in ratings; a buyer's run re-scores the supplier.

## An operator says the bundle refuses the batch

- "no valid ML-DSA-65 signature": the batch or signature file was changed
  in transit, or the keys file is not ours. Download all three again.
- "the keys file holds no export keys": they downloaded something else as
  `export-keys.json`.
- "run window closed": ask for a new batch; the old one lapses at its
  deadline.

## An upload is refused

The batch's page shows the reason. Usually:

- "challenges not accounted for": the log was cut or edited. Upload the
  file the bundle wrote, whole.
- "chain broken": entries were reordered, or this is another batch's log.
- "challenge not in this batch" or "does not answer its challenge": a
  record from another run was pasted in. Treat a repeat as a possible
  dispute and tell the signer.
- A handshake check failure (for example "leaf certificate not valid
  now"): the server's certificate is wrong for the name; the operator fixes
  it and runs a new batch.

## Spot checks

For an E4 result that moves a band, the signer may ask the operator for a
fresh batch of five challenges against a sample of the same endpoints. A
spot check that disagrees with the upload is a dispute (runbook
`disputes.md`); hold the upload's results meanwhile by excluding the
endpoints in question.

## Releasing the bundle

CI builds `cmd/pqr-onprem` for arm64 and amd64, pushes it to the public
registry `pqr-onprem`, signs it and attaches its SBOM, as for the evidence
container. Put the digest in `infra/config.json` (`stage6.onprem_image`)
with the release notes; the pages show it.
