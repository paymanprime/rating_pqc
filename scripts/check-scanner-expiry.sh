#!/usr/bin/env bash
# Fails when the probe description file's Expires is fewer than N days away
# (default 90), which forces a refresh well before the date.
set -euo pipefail
min_days=${1:-90}
file=${2:-deploy/scanner/scanner.json}
expires=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["expires"])' "$file")
python3 - "$expires" "$min_days" <<'PY'
import sys, datetime
exp = datetime.datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00"))
left = (exp - datetime.datetime.now(datetime.timezone.utc)).days
need = int(sys.argv[2])
print(f"probing.txt Expires {exp.isoformat()}: {left} days left (minimum {need})")
sys.exit(0 if left >= need else 1)
PY
