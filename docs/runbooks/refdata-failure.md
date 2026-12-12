# Runbook: a reference-data source fails or is stale

Alarm `refdata-stale-<source>`: no good run for 48 hours. The last good copy
stays in force; the classifier never runs against an empty store.

1. Read the latest snapshot record: `refdata show -source <source>` and the
   `refdata/<source>/snapshots/` objects (status and error).
2. `fetch_failed`: check the upstream (CCADB has failed before with HTTP 401
   on the V4 report; the job falls back from V5 to V4 automatically). Re-run
   with `refdata run -source <source>` once it is back.
3. `invariant_failed`: the data changed shape or moved more than the
   tolerance (anchors 10%, CCADB rows 5%, CDN prefixes 20%). Look at what
   changed before accepting anything; an unknown constraint field in the Chrome
   Root Store needs a loader change and review.
4. A failed CCADB cross-check does not stop the job, but the classifier cannot
   be signed off in Stage 1 until the difference is explained in writing.
