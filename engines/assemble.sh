#!/usr/bin/env bash
# Merge per-platform engines/build.sh outputs into one bundle dir and write SHA256SUMS
# (SPEC §C.pkg). Shared files (sources, scripts, patches, licence fragment) must match.
# Usage: engines/assemble.sh <bundle-dir> <platform-out>...
set -euo pipefail

bundle=${1:?usage: $0 <bundle-dir> <platform-out>...}
shift
[ "$#" -ge 1 ] || { echo "assemble.sh: no platform outputs" >&2; exit 2; }
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

mkdir -p "$bundle"
for part in "$@"; do
  (cd "$part" && find . -type f) | while IFS= read -r f; do
    f=${f#./}
    if [ -e "$bundle/$f" ]; then
      cmp -s "$part/$f" "$bundle/$f" || { echo "assemble.sh: $f differs in $part" >&2; exit 1; }
    else
      mkdir -p "$bundle/$(dirname "$f")"
      cp "$part/$f" "$bundle/$f"
    fi
  done
done
# Artifacts drop the executable bit.
chmod 755 "$bundle"/bin/*/* "$bundle"/scripts/*.sh
(cd "$bundle" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort \
  | while IFS= read -r f; do sha256 "$f"; done) > "$bundle/SHA256SUMS"
echo "assemble.sh: $bundle ($(cd "$bundle/bin" && echo *))"
