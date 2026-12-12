# Runbook: the extraction agent

The agent proposes answers and grades from a supplier's documents; the
signer always decides. It runs as its own service (`agent`) whose only
route out is the model API.

## Turning it off

`admin flag set agent false -by WHO -reason WHY` stops new proposals at
once: the service keeps running and puts each extraction job back for an
hour, so the queue resumes when the flag is turned on again. To stop the service,
set `stage4.model.url` to empty in `infra/config.json` and apply.

## Proposals stop

1. `/pqr/agent` log: `agent stopped` with `no model configured` means the
   model settings or the `model-api-key` secret are missing.
2. Model API errors (401, 429, 5xx): check the key and the provider's
   status. A connection timeout usually means the provider's addresses
   changed: compare `stage4.model_cidrs` with the provider's published list
   and apply.

## A suspected injection

If a document appears to have steered a proposal (a quote not in the
document, an answer that contradicts the pages), the guard should have
refused it. Turn the agent off, add the document (redacted) to
`agent/corpus/` as an adversarial case, and run the corpus workflow
against the model before turning it on again.
