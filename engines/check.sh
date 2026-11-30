#!/usr/bin/env bash
# Engine build checks (SPEC §C.engine, V13).
# Usage: engines/check.sh charon_no_shared_objects <strongswan-stage-dir>
#        engines/check.sh engines_self_contained <engine-binary>...
set -euo pipefail

fail() { printf '%s: FAIL. %s\n' "$check" "$*" >&2; exit 1; }

# V13: the monolithic static charon build installs no shared object or plugin. libtool .la files
# describe the static archives; each must name no shared library (dlname='').
charon_no_shared_objects() {
  local root=${1:?strongswan stage dir}
  [ -d "$root" ] || fail "$root is not a directory"
  [ -n "$(find "$root" -type f -name charon)" ] || fail "no charon under $root"
  local hits
  hits=$(find "$root" \( -name '*.so' -o -name '*.so.*' -o -name '*.dylib' -o -name '*.bundle' \) \
    -print)
  [ -z "$hits" ] || fail "shared objects installed:
$hits"
  # grep -L exit status differs between BSD and GNU grep; the listing alone decides.
  hits=$(find "$root" -name '*.la' -exec grep -LxF "dlname=''" {} + || true)
  [ -z "$hits" ] || fail "libtool archives naming a shared library:
$hits"
  echo "$check: ok"
}

# Engines link only OS libraries dynamically; every lock dep is static.
engines_self_contained() {
  [ "$#" -ge 1 ] || fail "no binaries given"
  local bin libs bad
  for bin in "$@"; do
    [ -f "$bin" ] || fail "$bin missing"
    [ "$(head -c2 "$bin")" != '#!' ] || fail "$bin is a script (libtool wrapper?)"
    case "$(uname -s)" in
      Darwin)
        libs=$(otool -L "$bin" | tail -n +2 | awk '{print $1}')
        bad=$(printf '%s\n' "$libs" | grep -vE '^/usr/lib/(libSystem\.B|libresolv\.9|libiconv\.2)\.dylib$' || true)
        ;;
      Linux)
        libs=$(readelf -d "$bin" | sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p')
        bad=$(printf '%s\n' "$libs" \
          | grep -vE '^(libc\.so\.6|libm\.so\.6|libpthread\.so\.0|libdl\.so\.2|librt\.so\.1|libresolv\.so\.2|ld-linux-[a-z0-9_-]+\.so\.[0-9]+)$' \
          || true)
        ;;
      *) fail "unsupported OS $(uname -s)" ;;
    esac
    [ -z "$bad" ] || fail "$bin links non-OS libraries:
$bad"
    echo "$check: ${bin##*/} ok ($(printf '%s' "$libs" | tr '\n' ' '))"
  done
}

check=${1:?usage: $0 charon_no_shared_objects|engines_self_contained ...}
shift
case "$check" in
  charon_no_shared_objects|engines_self_contained) "$check" "$@" ;;
  *) echo "check.sh: unknown check $check" >&2; exit 2 ;;
esac
