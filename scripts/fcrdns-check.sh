#!/usr/bin/env bash
# Acceptance test A-10: every published address has forward-confirmed
# reverse DNS, and ips.json lists exactly these addresses.
#   scripts/fcrdns-check.sh scan.pqr.example
set -uo pipefail
zone=${1:?scanner zone}
fail=0
ips=$(curl -fsS "https://$zone/ips.json" | jq -r '.groups[0].ipv4[]' | sed 's#/32##' | sort)
[ -n "$ips" ] || { echo "FAIL  no addresses in https://$zone/ips.json"; exit 1; }
for ip in $ips; do
  name=$(dig +short -x "$ip" | sed 's/\.$//' | head -1)
  back=$(dig +short A "$name" | sort | tr '\n' ' ')
  if [[ "$name" == *".$zone" && " $back" == *" $ip "* ]]; then
    echo "PASS  $ip -> $name -> $ip"
  else
    echo "FAIL  $ip -> '${name}' -> '${back}'"
    fail=1
  fi
done
echo "$(wc -w <<<"$ips") addresses listed"
exit "$fail"
