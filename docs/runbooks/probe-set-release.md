# Runbook: releasing and rolling back probe set R0.1

## Release day (Fri 8 Jan)

1. 09:00 go/no-go: C, P and M. The evidence: Gate 1 (the lab on the release
   commit), Gate 2 (panel record, V1(b) report), U-10, U-14, the signed-off
   characterised files. Any "no" holds the release.
2. 10:00 enable: `admin flag set probe_set_r01 true -by C -reason "R0.1 release"`.
3. Within two hours C reads the first public checks: each new finding's
   wording, the P4 classes and drop findings on the `pqr-probe-set-r01`
   dashboard, and the record checker (no failures, nothing unchecked).

## Roll back

`admin flag set probe_set_r01 false -by <who> -reason "<why>"`. New checks
plan Stage 1's probes within a minute. Checks already planned under R0.1
finish under it, because each check's probe set is fixed when it is planned
and its jobs carry the version.

If the prober itself is at fault (not only the new probes), also pin the
previous prober: `infra/probe/pins.json` with `{"prober": "<previous digest>"}`
and merge; the deploy needs the usual approval.

## Signs that call for a roll-back

- `record-check-failed` repeatedly, across unrelated servers.
- A jump in `PQF` with cause SPLIT or PQLOST on well-known sites that serve
  browsers without trouble.
- Checks slower than before: `check-over-45-minutes`, or limiter peaks above
  the limits in the probe results.
- Complaints about the new findings' wording that M and C agree are right.
