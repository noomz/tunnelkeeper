#!/usr/bin/env bash
# packaging/macos/sparkle-fetch.sh (sourced by packaging/macos/build.sh, T62): the Sparkle tarball must
# match the pinned sha256 every run, fresh download or cache, and carry the LICENSE THIRD-PARTY-LICENSES
# ships. No network: a fake release, sparkle_download replaced by a copy. macOS + Linux.
#
#   ci/sparkle_fetch_test.sh
# shellcheck disable=SC2015  # "cmd && ok || bad": ok never fails
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fails=0
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fails=$((fails + 1)); }

# shellcheck source=packaging/macos/sparkle-fetch.sh
. "$src/packaging/macos/sparkle-fetch.sh"
real_version=$sparkle_version real_sha256=$sparkle_sha256

# 1. The real pin is well formed and its LICENSE copy exists (the build compares against it).
[[ $real_version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && ok "pinned version $real_version" || bad "pinned version '$real_version'"
[[ $real_sha256 =~ ^[0-9a-f]{64}$ ]] && ok "pinned sha256 is 64 lowercase hex" || bad "pinned sha256 '$real_sha256'"
grep -q 'Permission is hereby granted' "$src/packaging/macos/sparkle/LICENSE" \
  && ok "packaging/macos/sparkle/LICENSE holds the MIT text" || bad "packaging/macos/sparkle/LICENSE missing or not MIT"

# Fake repo (LICENSE copy) + fake release tarball.
repo=$t/repo
mkdir -p "$repo/packaging/macos/sparkle" "$t/rel/Sparkle.framework/Versions/B" "$t/rel/bin"
printf 'fake Sparkle licence\n' >"$repo/packaging/macos/sparkle/LICENSE"
cp "$repo/packaging/macos/sparkle/LICENSE" "$t/rel/LICENSE"
echo fw >"$t/rel/Sparkle.framework/Versions/B/Sparkle"
sparkle_version=9.9.9
tar -C "$t/rel" -cJf "$t/good.tar.xz" .
sparkle_sha256=$(sparkle_sum <"$t/good.tar.xz" | cut -d' ' -f1)
printf 'other licence\n' >"$t/rel/LICENSE"
tar -C "$t/rel" -cJf "$t/badlic.tar.xz" .

downloads=$t/downloads
serve=$t/good.tar.xz
sparkle_download() { echo "$1" >>"$downloads"; [ -f "$serve" ] || return 1; cp "$serve" "$2"; }
log() { printf '%s\n' "$*" >&2; }
die() { printf 'DIE %s\n' "$*" >&2; exit 1; }
export TK_SPARKLE_CACHE=$t/cache
cached=$TK_SPARKLE_CACHE/9.9.9/Sparkle-9.9.9.tar.xz

run() { # <name>: sparkle_dir in a subshell; stdout → $t/out, stderr → $t/err
  : >"$downloads"
  ( sparkle_dir ) >"$t/out" 2>"$t/err"
}

# 2. No cache: download from the versioned release URL, checked, cached, unpacked with the framework.
if run && d=$(cat "$t/out") && [ -f "$d/Sparkle.framework/Versions/B/Sparkle" ] && [ -f "$cached" ]; then
  ok "fresh download unpacked and cached"
else bad "fresh download: $(cat "$t/err")"; fi
grep -qx 'https://github.com/sparkle-project/Sparkle/releases/download/9.9.9/Sparkle-9.9.9.tar.xz' "$downloads" \
  && ok "download URL names the pinned version" || bad "download URL: $(cat "$downloads")"
rm -rf "$(cat "$t/out")"

# 3. Cached: no download, unpacked afresh into a new dir.
if run && [ ! -s "$downloads" ] && [ -f "$(cat "$t/out")/LICENSE" ]; then ok "cache used, no download"; else bad "cache used: $(cat "$t/err")"; fi
rm -rf "$(cat "$t/out")"

# 4. Cached tarball changed after download: refused, not replaced.
printf 'x' >>"$cached"
if run; then bad "tampered cache refused"; else
  grep -q 'cached .* has sha256 .* pinned' "$t/err" && [ ! -s "$downloads" ] && ok "tampered cache refused" || bad "tampered cache: $(cat "$t/err")"
fi
rm -rf "$TK_SPARKLE_CACHE"

# 5. Download that does not match the pin: refused, nothing cached.
serve=$t/badlic.tar.xz
if run; then bad "mismatched download refused"; else
  grep -q 'downloaded Sparkle-9.9.9.tar.xz has sha256 .* refused' "$t/err" && [ -z "$(ls -A "$TK_SPARKLE_CACHE/9.9.9")" ] \
    && ok "mismatched download refused, nothing cached" || bad "mismatched download: $(cat "$t/err"); $(ls -A "$TK_SPARKLE_CACHE/9.9.9")"
fi

# 6. Download fails: refused, nothing cached.
serve=$t/none
if run; then bad "failed download refused"; else
  grep -q 'download of Sparkle-9.9.9.tar.xz failed' "$t/err" && [ -z "$(ls -A "$TK_SPARKLE_CACHE/9.9.9")" ] \
    && ok "failed download refused, nothing cached" || bad "failed download: $(cat "$t/err")"
fi

# 7. Pinned tarball whose LICENSE differs from the tracked copy: refused, temp dir removed.
serve=$t/badlic.tar.xz
sparkle_sha256=$(sparkle_sum <"$t/badlic.tar.xz" | cut -d' ' -f1)
rm -rf "$TK_SPARKLE_CACHE"
tmpdir=$t/tmp; mkdir -p "$tmpdir"
if TMPDIR=$tmpdir run; then bad "LICENSE drift refused"; else
  grep -q 'LICENSE in Sparkle-9.9.9.tar.xz differs from packaging/macos/sparkle/LICENSE' "$t/err" && [ -z "$(ls -A "$tmpdir")" ] \
    && ok "LICENSE drift refused, temp dir removed" || bad "LICENSE drift: $(cat "$t/err"); left: $(ls -A "$tmpdir")"
fi

[ "$fails" = 0 ] && echo "sparkle_fetch_test: ok" || { echo "sparkle_fetch_test: $fails FAILED"; exit 1; }
