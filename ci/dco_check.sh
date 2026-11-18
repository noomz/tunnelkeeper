#!/usr/bin/env bash
# DCO (SPEC §C.lic): every non-merge commit in <base>..<head> carries a
# Signed-off-by trailer matching its author.
# Usage: ci/dco_check.sh <base> <head>
set -euo pipefail

[ "$#" -eq 2 ] || { echo "usage: $0 <base> <head>" >&2; exit 2; }
fail=0

for c in $(git rev-list --no-merges "$1..$2"); do
  author=$(git log -1 --format='%an <%ae>' "$c")
  if ! git log -1 --format='%(trailers:key=Signed-off-by,valueonly)' "$c" | grep -qxF "$author"; then
    echo "dco_check: FAIL. $(git log -1 --format='%h %s' "$c") has no 'Signed-off-by: $author'" >&2
    fail=1
  fi
done

[ "$fail" -eq 0 ] && echo "dco_check: ok"
exit "$fail"
