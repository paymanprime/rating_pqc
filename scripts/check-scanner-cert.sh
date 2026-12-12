#!/usr/bin/env bash
# The live scanner certificate passes our own check and does not expire within
# N days (default 14). Skipped while the product domain is the placeholder.
set -euo pipefail
days=${1:-14}
zone=$(jq -r .scanner_zone deploy/scanner/scanner.json)
if [[ "$zone" == *.example ]]; then
  echo "skipped: $zone is the documentation placeholder"
  exit 0
fi
go run ./cmd/selfcheck -host "$zone" -min-days "$days"
