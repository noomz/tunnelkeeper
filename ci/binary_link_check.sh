#!/usr/bin/env bash
# V8: our binaries link only OS system libraries, never GPL code.
# Usage: ci/binary_link_check.sh <binary>...
# Bundled Engines (Contents/Helpers, /usr/libexec/tunnelkeeper) are not passed here.
set -euo pipefail

[ "$#" -ge 1 ] || { echo "usage: $0 <binary>..." >&2; exit 2; }
fail=0

for bin in "$@"; do
  case "$(uname -s)" in
    Darwin)
      libs=$(otool -L "$bin" | tail -n +2 | awk '{print $1}')
      bad=$(printf '%s\n' "$libs" | grep -vE '^(/usr/lib/|/System/Library/)' || true)
      ;;
    Linux)
      libs=$(ldd "$bin" | awk '{print $1}')
      bad=$(printf '%s\n' "$libs" | grep -vE '^(linux-vdso\.so|/lib(64)?/ld-linux.*|ld-linux.*|libc\.so|libm\.so|libgcc_s\.so|libpthread\.so|libdl\.so|librt\.so)' || true)
      ;;
    *) echo "binary_link_check: unsupported OS $(uname -s)" >&2; exit 2 ;;
  esac
  if [ -n "$bad" ]; then
    echo "binary_link_check: FAIL. $bin links non-system libraries:" >&2
    printf '%s\n' "$bad" | sed 's/^/  /' >&2
    fail=1
  fi
done

[ "$fail" -eq 0 ] && echo "binary_link_check: ok"
exit "$fail"
