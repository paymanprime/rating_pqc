# Runbook: announcing a method change (method 1.1)

Stage 5 plan, "Notice procedure"; M-3, X-04. A method change is announced
30 days before it comes into force, with a back-test. Every buyer gets the
list of its suppliers whose band would change or whose score would move by
more than one point; each such supplier gets its own before-and-after,
through a buyer that has written to it. Earlier ratings keep their method
version and recompute bit for bit.

## Dates (global flags)

| Flag | Value | Effect |
|---|---|---|
| `method11_notice` | `"2027-06-01T00:00:00Z"` | From then, supplier pages show the rating under both methods, labelled (`pqr.rating_preview`) |
| `method11_from` | `"2027-07-01T00:00:00Z"` | From then, new ratings use 1.1 |

Set with `admin flag set NAME VALUE -by A -reason WHY`. The notice must come
before the date in force, or the ratings worker refuses both. To postpone,
move `method11_from` later (and tell buyers); to cancel during the notice,
set both to `null`: the preview disappears and nothing changes.

## Steps

1. **3 May: back-test** on the portfolio frozen on 30 April:
   `admin backtest -as-of 2027-04-30 -b 5000 -out s3:results-shadow/admin/backtest-11.md -notices s3:results-shadow/admin/notices-11.json`.
   It exits 1 unless no zone signed with a current algorithm lowers a score
   (X-03); the report's "Signing a zone never lowers a score" section says
   how many. The comparisons table goes into the method paper.
2. **By 25 May: review the notice list.** Spot-check five suppliers on it
   and five not on it against their ratings under both methods (the
   supplier page's preview, once the notice flag is set on staging).
3. **1 June: set `method11_notice`, then send:**
   `admin method11 notify -in s3:results-shadow/admin/notices-11.json -by A`.
   It queues one notice per buyer (to its owners and analysts) and one
   letter per listed supplier per buyer; job keys name the method, buyer
   and supplier, so running it again sends nothing twice.
4. **Letters not sent** are logged by the worker ("method letter not sent:
   the buyer has not written to the supplier"). That is by design: which
   buyers monitor a supplier is confidential.
5. **Through June: disputes about 1.1** go through the normal dispute
   route (`docs/runbooks/disputes.md`); a finding that is wrong is
   corrected before 1 July.
6. **1 July: 1.1 in force** (the flag set on 1 June does it). Check the
   first ratings computed after midnight carry method 1.1.0, and that
   `admin ratings recompute -since 24h` exits 0.
