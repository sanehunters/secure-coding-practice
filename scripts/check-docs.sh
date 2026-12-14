#!/usr/bin/env bash
# Lint: every guidance doc has a TL;DR within the first 15 lines, and relative links resolve.
set -uo pipefail
cd "$(dirname "$0")/.."; fail=0
for f in rules/*.md languages/*.md domains/*.md detection/*.md checklists/*.md; do
  [ -f "$f" ] || continue
  head -15 "$f" | grep -q '^## TL;DR' || { echo "missing early '## TL;DR' heading: $f"; fail=1; }
  grep -oE '\]\((\.\.?/)[^)#]+' "$f" | sed 's/^](//' | while read -r l; do
    [ -e "$(dirname "$f")/$l" ] || echo "broken link in $f -> $l"; done
done | tee /tmp/scp-check.$$ ; [ -s /tmp/scp-check.$$ ] && fail=1; rm -f /tmp/scp-check.$$
exit $fail
