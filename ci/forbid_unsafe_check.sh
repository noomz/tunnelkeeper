#!/usr/bin/env bash
# V10: every crate root carries #![forbid(unsafe_code)], except tunnelkeeper-platform.
set -euo pipefail

allowed_unsafe='tunnelkeeper-platform'
fail=0

while IFS=$'\t' read -r pkg kind src; do
  [ "$pkg" = "$allowed_unsafe" ] && continue
  if ! grep -qxF '#![forbid(unsafe_code)]' "$src"; then
    echo "forbid_unsafe_check: FAIL. $pkg ($kind) $src lacks #![forbid(unsafe_code)]" >&2
    fail=1
  fi
done < <(cargo metadata --no-deps --format-version 1 \
  | jq -r '.packages[] | .name as $n | .targets[] | [$n, (.kind | join(",")), .src_path] | @tsv')

[ "$fail" -eq 0 ] && echo "forbid_unsafe_check: ok"
exit "$fail"
