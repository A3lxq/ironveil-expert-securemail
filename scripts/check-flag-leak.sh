#!/usr/bin/env bash
# check-flag-leak.sh — computes all 10 real flag values from the
# (gitignored) release secret and confirms none of them appear
# anywhere in the tracked, public source tree. Run before every
# commit/push that touches vm/ or flags/, and before uploading an OVA.
set -euo pipefail
cd "$(dirname "$0")/.."

SECRET_FILE="organizer/release-secret.txt"
if [ ! -f "$SECRET_FILE" ]; then
  echo "Missing $SECRET_FILE -- nothing to check against." >&2
  exit 1
fi
SECRET=$(cat "$SECRET_FILE")

leak=0
for n in $(seq 1 10); do
  value=$(RELEASE_SECRET="$SECRET" python3 -c "
import sys
sys.path.insert(0, 'flags')
from generate_flags import flag_for
print(flag_for($n, '$SECRET'))
")
  hits=$(git ls-files | xargs grep -l --binary-files=without-match -- "$value" 2>/dev/null || true)
  if [ -n "$hits" ]; then
    echo "LEAK: flag $n ($value) found in:" >&2
    echo "$hits" >&2
    leak=1
  fi
done

if [ "$leak" -ne 0 ]; then
  echo "Aborting -- do not commit/push/upload until this is fixed." >&2
  exit 1
fi
echo "No flag-value leaks found in the tracked source tree."
