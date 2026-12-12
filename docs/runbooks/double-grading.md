# Runbook: the evidence analyst and double grading

Stage 5 plan, "People"; O-2, X-11. Evidence analysts (`staff_sso.analysts`)
grade the queue and nothing else. An analyst's grade that would move a
buyer's band is held until a signer approves it or returns it with a
reason. A keyed hash of each grade picks 10% of analysts' grades; each
picked grade joins V3's continuing run `double`, where a signer who did not
grade it first grades it again blind. Every Monday the worker measures
agreement on the week's pairs.

## Daily

- **Held grades** appear in the staff queue's "Held" list. A signer opens
  each, approves it (it applies, audited as the analyst's) or returns it
  with a reason (it goes back to the queue).
- **Second grades** appear in V3's blind view (`/staff/v3`) on run
  `double`. The view does not show the first grader. A signer never sees
  their own items there.

## The Monday review

The worker reviews the previous week (job `grading_week`) and records it in
`pqr.grading_week`: pairs, linear-weighted kappa on the three rubric
levels and on the five grades, each with a 95% bootstrap interval, and the
joint scale for continuity. The metric `GradingAlert` is 1 when the review
raises an alert, and the signer (`PQR_GRADING_ALERTS`) gets the review by
mail.

| Alert | What to do |
|---|---|
| Fewer than 30 pairs: pooled with the next week | Nothing; the next review includes them |
| Agreement below 0.80 on rubric or grade | The signer re-grades the week's sample, finds the rubric note the disagreements share, and revises it; the analyst is told which items and why |
| Pairs a full rubric level apart | Each becomes a worked example in the method paper |

To run a week's review again (after fixing data, say):
`scripts/run-task.sh admin grading review -week 2027-08-09` (a Monday).
It records the week once; a second run reports what is recorded.

## The auditor's check

The auditor (or anyone) can confirm the sample was not chosen by hand:
`scripts/run-task.sh admin grading check -since 2027-08-02 -analysts a@x,b@y`
reproduces the keyed hash over every analyst grade since the date and
exits 1 if any picked grade is missing from run `double` or any other is
there. X-11 passes when the rate is between 9% and 11% and pooled
agreement is at least 0.80 on rubric and grade.

## Adding or removing an analyst

Add or remove the address in `staff_sso.analysts` in `infra/config.json`
and in the staff identity provider's group, and apply both stacks. An
address in that list can sign in to the staff portal only as an analyst.
