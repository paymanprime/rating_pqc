#!/usr/bin/env bash
# Applies .github/rulesets/main.json to the repository's default branch and
# turns on secret scanning with push protection. Run by an owner once a second
# reviewer exists: the ruleset requires an approval from someone other than
# the author and signed commits, so a one-person repository could not merge.
#   scripts/github/apply-ruleset.sh paymanprime/rating_pqc
set -euo pipefail
repo=${1:?owner/repo}
gh api -X POST "repos/$repo/rulesets" --input .github/rulesets/main.json
gh api -X PATCH "repos/$repo" \
  -F 'security_and_analysis[secret_scanning][status]=enabled' \
  -F 'security_and_analysis[secret_scanning_push_protection][status]=enabled'
gh api -X PUT "repos/$repo/environments/production" --input - <<'JSON'
{"prevent_self_review": true, "deployment_branch_policy": {"protected_branches": true, "custom_branch_policies": false}}
JSON
echo "Ruleset, secret scanning and the production environment are set. Add the reviewers to the environment in the repository settings."
