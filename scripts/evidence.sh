#!/usr/bin/env bash
# Acceptance test A-23: store each test's output as evidence with its SHA-256
# in a manifest, under evidence/<date>/ in the evidence bucket (retention
# locked). Usage: scripts/evidence.sh <bucket> <date> <file>...
#   scripts/evidence.sh pqr-evidence-222222222222 2026-12-14 A-*.txt
set -euo pipefail
bucket=${1:?bucket}; day=${2:?date}; shift 2
manifest=$(mktemp)
for f in "$@"; do
  sum=$(sha256sum "$f" | cut -d' ' -f1)
  aws s3 cp --only-show-errors "$f" "s3://$bucket/evidence/$day/$(basename "$f")"
  printf '%s  %s\n' "$sum" "$(basename "$f")" >> "$manifest"
done
aws s3 cp --only-show-errors "$manifest" "s3://$bucket/evidence/$day/MANIFEST.sha256"
echo "$(wc -l < "$manifest") files and MANIFEST.sha256 stored under s3://$bucket/evidence/$day/"
cat "$manifest"
