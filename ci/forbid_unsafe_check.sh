#!/usr/bin/env bash
# V10: every crate root carries #![forbid(unsafe_code)], except
# tunnelkeeper-platform, and two crates whose root carries #![deny(unsafe_code)]
# with one #[allow(unsafe_code)], on their one macOS module:
#   tunnelkeeper-keychain  mod macos;          (Security framework backend, T27)
#   tunnelkeeper-gui       mod macos_webview;  (SAML window WebKit hooks, T32)
# Nothing outside that module's directory may allow unsafe again.
set -euo pipefail

allowed_unsafe='tunnelkeeper-platform'
fail=0

# <crate root> <module name>
deny_root_ok() {
  local root=$1 module=$2 dir
  dir=$(dirname "$root")
  grep -qxF '#![deny(unsafe_code)]' "$root" || return 1
  local allows
  allows=$(grep -rn 'allow(unsafe_code)' "$dir" | grep -v "^$dir/$module/" || true)
  [ "$(printf '%s\n' "$allows" | grep -c .)" -eq 1 ] || return 1
  grep -A1 -xF '#[allow(unsafe_code)]' "$root" | grep -qxF "mod $module;"
}

deny_module() { # <pkg> <kind> → module name, or nothing
  case "$1:$2" in
    tunnelkeeper-keychain:lib) echo macos ;;
    tunnelkeeper-gui:bin) echo macos_webview ;;
  esac
}

while IFS=$'\t' read -r pkg kind src; do
  [ "$pkg" = "$allowed_unsafe" ] && continue
  module=$(deny_module "$pkg" "$kind")
  if [ -n "$module" ]; then
    if ! deny_root_ok "$src" "$module"; then
      echo "forbid_unsafe_check: FAIL. $pkg ($kind) $src: needs #![deny(unsafe_code)] and a single #[allow(unsafe_code)] on mod $module;" >&2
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
