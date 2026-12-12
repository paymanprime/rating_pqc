#!/usr/bin/env bash
# Stage 0 baseline check (acceptance test A-20; Stage 0 plan, appendix C).
# Run with read-only credentials in each account, with ACCOUNT set to the
# account ID; set MANAGEMENT=yes in the management account for the trail and
# root-management checks. Prints PASS or FAIL per line; exits 1 if anything
# failed.
set -uo pipefail
: "${ACCOUNT:?set ACCOUNT to the account ID}"
fail=0
expect() { # name, wanted, got
  if [ "$3" = "$2" ]; then echo "PASS  $1"; else echo "FAIL  $1 (got '$3', want '$2')"; fail=1; fi
}
REGIONS="us-east-1 us-west-2 eu-central-1"

expect "no IAM users" 0 "$(aws iam list-users --query 'length(Users)' --output text)"
expect "account public-access block" "[true,true,true,true]" \
  "$(aws s3control get-public-access-block --account-id "$ACCOUNT" --output json --query \
    '[PublicAccessBlockConfiguration.BlockPublicAcls, PublicAccessBlockConfiguration.IgnorePublicAcls, PublicAccessBlockConfiguration.BlockPublicPolicy, PublicAccessBlockConfiguration.RestrictPublicBuckets]' \
    | tr -d ' \n')"
for r in $REGIONS; do
  expect "threat detection, $r" 1 "$(aws guardduty list-detectors --region "$r" --query 'length(DetectorIds)' --output text)"
  expect "disk encryption by default, $r" True \
    "$(aws ec2 get-ebs-encryption-by-default --region "$r" --query EbsEncryptionByDefault --output text)"
  expect "metadata tokens required by default, $r" required \
    "$(aws ec2 get-instance-metadata-defaults --region "$r" --query AccountLevel.HttpTokens --output text)"
done

if [ "${MANAGEMENT:-no}" = yes ]; then
  expect "organisation trail logging" True \
    "$(aws cloudtrail get-trail-status --name org-trail --query IsLogging --output text)"
  expect "trail validates log files" True \
    "$(aws cloudtrail describe-trails --trail-name-list org-trail --query 'trailList[0].LogFileValidationEnabled' --output text)"
  expect "root credentials managed centrally" yes \
    "$(aws iam list-organizations-features --query 'EnabledFeatures' --output text | grep -q RootCredentialsManagement && echo yes || echo no)"
fi
exit "$fail"
