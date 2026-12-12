# Runbook: the 15 March run (V6)

The protocol is fixed and published on 12 February with the frozen
population's SHA-256. On the day: two harness hosts, one per region, each
running `admin v6 run` with Google Chrome 164 or later.

## Before 00:00 UTC (19:30 Eastern on Sunday)

- Check each host's Chrome version (`google-chrome --version`); the harness
  refuses anything older than 164.
- Check `sha256sum frozen.json` equals the published digest.

## During the run

- Progress is printed every 50 endpoints. A stalled run is usually one
  endpoint hanging: each load has a 30-second limit, and a page that
  commits but never finishes counts as loaded.
- A crash: restart with the same frozen file; the results are written at
  the end, so a restarted run starts again from the first endpoint.

## Afterwards

- `admin v6 analyse -frozen frozen.json -results <both files> -out v6.md`.
- Network errors and timeouts are reported separately, not counted as
  Chrome's verdict.
- With fewer than 300 endpoints in a measure, the report says the sample is
  too small to show 95% as a lower bound.
- Publish on Wednesday 17 March: the frozen file, both result files, the
  report and the harness code.
