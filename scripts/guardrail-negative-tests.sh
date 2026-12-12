#!/usr/bin/env bash
# Acceptance test A-03: each call must fail with an explicit deny from an
# organisation policy. Run with the Operator and then the Admin permission set
# in the account named by ROLE_ACCOUNT (app or probe), using a profile per
# account. Nothing is created: every call is denied before it acts, and the
# arguments are deliberately incomplete where a call could succeed.
#   ROLE_ACCOUNT=probe AWS_PROFILE=probe-admin scripts/guardrail-negative-tests.sh
set -uo pipefail
: "${ROLE_ACCOUNT:?app or probe}"
fail=0
denied() { # description, command...
  local desc=$1; shift
  local out
  out=$("$@" 2>&1)
  if grep -q "explicit deny in a service control policy" <<<"$out"; then
    echo "PASS  $desc"
  else
    echo "FAIL  $desc: $(head -c 300 <<<"$out")"
    fail=1
  fi
}
denied "region outside the three" aws ec2 describe-instances --region ap-southeast-2
denied "stop the organisation trail" aws cloudtrail stop-logging --name org-trail
denied "create an IAM user" aws iam create-user --user-name guardrail-test
denied "turn off the public-access block" aws s3control put-public-access-block --account-id "$(aws sts get-caller-identity --query Account --output text)" \
  --public-access-block-configuration BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false
if [ "$ROLE_ACCOUNT" = probe ]; then
  det=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
  denied "delete the threat detector" aws guardduty delete-detector --detector-id "$det"
  denied "create a database" aws rds create-db-instance --db-instance-identifier guardrail-test --db-instance-class db.t4g.micro --engine postgres --allocated-storage 20 --master-username x --master-user-password 'x-never-used-1'
  denied "create a secret" aws secretsmanager create-secret --name guardrail-test --secret-string never-used
fi
exit "$fail"
