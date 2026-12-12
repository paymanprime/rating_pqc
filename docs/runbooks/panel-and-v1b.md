# Runbook: the regression panel or V1(b) blocks a release

Both run before a prober release (Stage 2 plan, "The regression panel" and
"Field agreement"); the commands are in `docs/stage2/manual-steps.md`.

## The panel blocks (`admin panel compare` exits 1)

1. Read the record: rule 1 (more A/B differences than A/A churn plus 0.5% of
   the observations) or rule 2 (one transition on three or more endpoints).
2. Rule 2: for each listed transition, look for the cause in the change log
   and the A/A run. Explained ones go back in with `-explained`; the record
   lists every difference either way.
3. A real regression: fix it, merge, and start the A/B run again (24 hours).
   The candidate is rebuilt from the merge.
4. Borderline (exit 3): run A/B a third time; the majority of the three
   decides.

## V1(b) fails

1. Fewer than 990 agree: look at the persisting disagreements first; a
   cluster with one cause (one CDN, one server family) is usually one bug.
2. Each persisting disagreement gets a bin after a packet capture on a probe
   host: E1 (inconsistent server), E2 (our bug), E3 (reference-tool bug), E4
   (offers differ in a way the harness missed).
3. E2 blocks: fix, re-run those hosts. E4: fix the harness and re-run.
4. Hosts skipped by the deny list or the guard, and hosts where P1a did not
   complete TLS 1.3, are not disagreements: they are left out, and the
   sample's 50% oversample replaces them within their stratum.

## The candidate misbehaves in production

The candidate only takes the panel's shadow groups from its own queue;
nothing it measures reaches a report. Remove it by deleting
`prober-candidate` from `infra/probe/pins.json`.
