#!/usr/bin/env bash
# Acceptance test A-11: the probe description file on each name, over TLS,
# with the required fields, Expires at least 150 days ahead, and files that
# differ only in Canonical.
#   scripts/probing-check.sh scan.pqr.example p01.use1.scan.pqr.example ...
set -uo pipefail
fail=0
first=""
for name in "$@"; do
  body=$(curl -fsS "https://$name/.well-known/probing.txt") || { echo "FAIL  $name: no file"; fail=1; continue; }
  for f in Description Contact Expires Preferred-Languages Canonical; do
    grep -q "^$f: " <<<"$body" || { echo "FAIL  $name: missing $f"; fail=1; }
  done
  grep -q "^Canonical: https://$name/.well-known/probing.txt$" <<<"$body" || { echo "FAIL  $name: Canonical"; fail=1; }
  exp=$(sed -n 's/^Expires: //p' <<<"$body")
  days=$(( ($(date -d "$exp" +%s) - $(date +%s)) / 86400 ))
  [ "$days" -ge 150 ] || { echo "FAIL  $name: Expires in $days days"; fail=1; }
  rest=$(grep -v '^Canonical: ' <<<"$body")
  [ -z "$first" ] && first=$rest
  [ "$rest" = "$first" ] || { echo "FAIL  $name: differs in more than Canonical"; fail=1; }
  echo "checked $name (Expires in $days days)"
done
[ "$fail" = 0 ] && echo PASS
exit "$fail"
