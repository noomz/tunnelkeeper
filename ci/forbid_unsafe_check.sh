#!/usr/bin/env bash
# V10: every crate root carries #![forbid(unsafe_code)], except
# tunnelkeeper-platform, and tunnelkeeper-keychain whose root carries
# #![deny(unsafe_code)] with one #[allow(unsafe_code)], on `mod macos;`
# (its Security framework backend, T27). Nothing outside src/macos/ may
# allow unsafe again.
set -euo pipefail

allowed_unsafe='tunnelkeeper-platform'
fail=0

keychain_lib_ok() {
  local root=$1 dir
  dir=$(dirname "$root")
  grep -qxF '#![deny(unsafe_code)]' "$root" || return 1
  local allows
  allows=$(grep -rn 'allow(unsafe_code)' "$dir" | grep -v "^$dir/macos/" || true)
  [ "$(printf '%s\n' "$allows" | grep -c .)" -eq 1 ] || return 1
  grep -A1 -xF '#[allow(unsafe_code)]' "$root" | grep -qxF 'mod macos;'
}

while IFS=$'\t' read -r pkg kind src; do
  [ "$pkg" = "$allowed_unsafe" ] && continue
  if [ "$pkg" = tunnelkeeper-keychain ] && [ "$kind" = lib ]; then
    if ! keychain_lib_ok "$src"; then
      echo "forbid_unsafe_check: FAIL. $pkg ($kind) $src: needs #![deny(unsafe_code)] and a single #[allow(unsafe_code)] on mod macos;" >&2
      fail=1
    fi
    continue
  fi
  if ! grep -qxF '#![forbid(unsafe_code)]' "$src"; then
    echo "forbid_unsafe_check: FAIL. $pkg ($kind) $src lacks #![forbid(unsafe_code)]" >&2
    fail=1
  fi
done < <(cargo metadata --no-deps --format-version 1 \
  | jq -r '.packages[] | .name as $n | .targets[] | [$n, (.kind | join(",")), .src_path] | @tsv')

[ "$fail" -eq 0 ] && echo "forbid_unsafe_check: ok"
exit "$fail"
