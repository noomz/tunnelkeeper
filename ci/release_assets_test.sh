#!/usr/bin/env bash
# Test of packaging/release/assets.sh (T36): the exact release asset set and SHA256SUMS, on dummy files in a
# temp dir. Every refusal must name the file. macOS + Linux.
#
#   ci/release_assets_test.sh
# shellcheck disable=SC2016  # sh -c scripts expand in the child shell
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
assets=$src/packaging/release/assets.sh
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fails=0
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fails=$((fails + 1)); }

v=$(awk -F'"' '/^\[/ { s = ($0 == "[workspace.package]") } s && /^version *=/ { print $2; exit }' "$src/Cargo.toml")
[ -n "$v" ] || { echo "release_assets_test: no workspace version" >&2; exit 2; }
draft_set() { # <dir>: the CI assets as dummy files
  mkdir -p "$1"
  for a in amd64 arm64; do
    for n in "tunnelkeeper_${v}_$a.deb" "tunnelkeeper-gui_${v}_$a.deb" "tunnelkeeper-$v-linux-$a.tar.gz"; do echo "$n" >"$1/$n"; done
  done
  echo src >"$1/tunnelkeeper-$v-engine-sources.tar.gz"
  echo lic >"$1/THIRD-PARTY-LICENSES"
}
final_set() { draft_set "$1"; echo dmg >"$1/Tunnelkeeper-$v-arm64.dmg"; }
released() { final_set "$1"; "$assets" final "$v" "$1" >/dev/null; }

passes() { # <check> <cmd...>
  local name=$1
  shift
  if "$@" >"$t/out" 2>&1; then ok "$name"; else bad "$name"; cat "$t/out"; fi
}
fails_naming() { # <check> <name in message> <cmd...>
  local name=$1 want=$2
  shift 2
  if "$@" >"$t/out" 2>&1; then bad "$name (passed)"; return; fi
  if grep -qF -- "$want" "$t/out"; then ok "$name"; else bad "$name (no '$want' in: $(cat "$t/out"))"; fi
}
case_dir() { rm -rf "$t/c"; mkdir -p "$t/c"; echo "$t/c"; }

# Positive.
d=$(case_dir); draft_set "$d"
passes "draft: exact CI set passes" "$assets" draft "$v" "$d"
d=$(case_dir); final_set "$d"
passes "final: exact set writes SHA256SUMS" "$assets" final "$v" "$d"
if [ "$(awk '{ print $2 }' "$d/SHA256SUMS" | tr '\n' ' ')" = "$(for f in "$d"/*; do [ "${f##*/}" = SHA256SUMS ] || echo "${f##*/}"; done | LC_ALL=C sort | tr '\n' ' ')" ] \
  && [ "$(wc -l <"$d/SHA256SUMS" | tr -d ' ')" = 9 ]; then
  ok "final: SHA256SUMS lists the 9 other assets, LC_ALL=C sorted"
else bad "final: SHA256SUMS content"; cat "$d/SHA256SUMS"; fi
if command -v sha256sum >/dev/null 2>&1; then c=(sha256sum -c --strict --quiet); else c=(shasum -a 256 -c --strict --quiet); fi
passes "final: SHA256SUMS checks with ${c[0]} -c --strict" sh -c 'cd "$1" && shift && "$@" SHA256SUMS' sh "$d" "${c[@]}"
passes "verify: released set passes" "$assets" verify "$v" "$d"

# Mutations.
d=$(case_dir); draft_set "$d"; rm "$d/tunnelkeeper-gui_${v}_arm64.deb"
fails_naming "draft: missing asset fails" "tunnelkeeper-gui_${v}_arm64.deb: missing" "$assets" draft "$v" "$d"
d=$(case_dir); draft_set "$d"; echo x >"$d/notes.txt"
fails_naming "draft: extra asset fails" "notes.txt: not a release asset" "$assets" draft "$v" "$d"
d=$(case_dir); draft_set "$d"; echo x >"$d/.DS_Store"
fails_naming "draft: extra dotfile fails" ".DS_Store: not a release asset" "$assets" draft "$v" "$d"
d=$(case_dir); draft_set "$d"; echo dmg >"$d/Tunnelkeeper-$v-arm64.dmg"
fails_naming "draft: dmg in the CI set fails" "Tunnelkeeper-$v-arm64.dmg: not a release asset" "$assets" draft "$v" "$d"
d=$(case_dir); draft_set "$d"; mv "$d/tunnelkeeper_${v}_amd64.deb" "$d/tunnelkeeper_${v}_x86_64.deb"
fails_naming "draft: misnamed arch fails (missing)" "tunnelkeeper_${v}_amd64.deb: missing" "$assets" draft "$v" "$d"
fails_naming "draft: misnamed arch fails (extra)" "tunnelkeeper_${v}_x86_64.deb: not a release asset" "$assets" draft "$v" "$d"
d=$(case_dir); draft_set "$d"; : >"$d/THIRD-PARTY-LICENSES"
fails_naming "draft: empty file fails" "THIRD-PARTY-LICENSES: empty" "$assets" draft "$v" "$d"
d=$(case_dir); draft_set "$d"; rm "$d/THIRD-PARTY-LICENSES"; mkdir "$d/THIRD-PARTY-LICENSES"
fails_naming "draft: directory in place of a file fails" "THIRD-PARTY-LICENSES: not a regular file" "$assets" draft "$v" "$d"
d=$(case_dir); draft_set "$d"
fails_naming "final: no dmg fails" "Tunnelkeeper-$v-arm64.dmg: missing" "$assets" final "$v" "$d"
d=$(case_dir); released "$d"
fails_naming "final: SHA256SUMS already there fails" "SHA256SUMS: not a release asset" "$assets" final "$v" "$d"
d=$(case_dir); released "$d"; printf 'X' | dd of="$d/tunnelkeeper-$v-linux-arm64.tar.gz" bs=1 seek=0 conv=notrunc 2>/dev/null
fails_naming "verify: byte changed after final fails" "tunnelkeeper-$v-linux-arm64.tar.gz: sha256 differs" "$assets" verify "$v" "$d"
d=$(case_dir); released "$d"; grep -v THIRD-PARTY-LICENSES "$d/SHA256SUMS" >"$t/s" && cp "$t/s" "$d/SHA256SUMS"
fails_naming "verify: unlisted file fails" "THIRD-PARTY-LICENSES: not listed in SHA256SUMS" "$assets" verify "$v" "$d"
d=$(case_dir); released "$d"; printf '%064d  %s\n' 0 notes.txt >>"$d/SHA256SUMS"
fails_naming "verify: SHA256SUMS naming a non-asset fails" "notes.txt: listed in SHA256SUMS" "$assets" verify "$v" "$d"
d=$(case_dir); released "$d"; echo x >"$d/notes.txt"
fails_naming "verify: extra file next to the set fails" "notes.txt: not a release asset" "$assets" verify "$v" "$d"
d=$(case_dir); released "$d"; rm "$d/SHA256SUMS"
fails_naming "verify: no SHA256SUMS fails" "SHA256SUMS: missing" "$assets" verify "$v" "$d"
d=$(case_dir); released "$d"; sed 's/  / /' "$d/SHA256SUMS" >"$t/s" && cp "$t/s" "$d/SHA256SUMS"
fails_naming "verify: malformed SHA256SUMS line fails" "malformed line" "$assets" verify "$v" "$d"
d=$(case_dir); released "$d"; LC_ALL=C sort -r "$d/SHA256SUMS" >"$t/s" && cp "$t/s" "$d/SHA256SUMS"
fails_naming "verify: unsorted SHA256SUMS fails" "not LC_ALL=C sorted" "$assets" verify "$v" "$d"

d=$(case_dir); draft_set "$d"; mv "$d/THIRD-PARTY-LICENSES" "$t/lic"; ln -s "$t/lic" "$d/THIRD-PARTY-LICENSES"
fails_naming "draft: symlinked asset fails" "THIRD-PARTY-LICENSES: not a regular file" "$assets" draft "$v" "$d"

# same: a re-download must be byte for byte what was checked, not just consistent with its own SHA256SUMS.
rm -rf "$t/a" "$t/b"; released "$t/a"; cp -R "$t/a" "$t/b"
passes "same: identical copy passes" "$assets" same "$t/a" "$t/b"
rm -rf "$t/b"; cp -R "$t/a" "$t/b"
f=tunnelkeeper-$v-linux-amd64.tar.gz
echo swapped >"$t/b/$f"
awk -v n="$f" -v h="$(if command -v sha256sum >/dev/null 2>&1; then sha256sum "$t/b/$f"; else shasum -a 256 "$t/b/$f"; fi | cut -d' ' -f1)" \
  '$2 == n { $0 = h "  " n } { print }' "$t/b/SHA256SUMS" >"$t/s" && cp "$t/s" "$t/b/SHA256SUMS"
passes "same: swapped asset with a consistent SHA256SUMS still verifies on its own" "$assets" verify "$v" "$t/b"
fails_naming "same: ... but differs from what was checked (asset named)" "$f: bytes differ" "$assets" same "$t/a" "$t/b"
fails_naming "same: ... and SHA256SUMS named" "SHA256SUMS: bytes differ" "$assets" same "$t/a" "$t/b"
rm -rf "$t/b"; cp -R "$t/a" "$t/b"; echo x >"$t/b/notes.txt"
fails_naming "same: extra file in the re-download fails" "notes.txt: in $t/b, not in $t/a" "$assets" same "$t/a" "$t/b"
rm -rf "$t/b"; cp -R "$t/a" "$t/b"; rm "$t/b/THIRD-PARTY-LICENSES"
fails_naming "same: file missing from the re-download fails" "THIRD-PARTY-LICENSES: in $t/a, not in $t/b" "$assets" same "$t/a" "$t/b"
rm -rf "$t/b"; cp -R "$t/a" "$t/b"; rm "$t/b/THIRD-PARTY-LICENSES"; ln -s "$t/a/THIRD-PARTY-LICENSES" "$t/b/THIRD-PARTY-LICENSES"
fails_naming "same: symlink in the re-download fails" "THIRD-PARTY-LICENSES: not a regular file" "$assets" same "$t/a" "$t/b"

# Wrong version: the version argument, and files named for another version.
d=$(case_dir); draft_set "$d"
fails_naming "draft: version argument not the workspace version fails" "version '9.9.9' is not the workspace version $v" "$assets" draft 9.9.9 "$d"
d=$(case_dir); draft_set "$d"; mv "$d/tunnelkeeper-$v-engine-sources.tar.gz" "$d/tunnelkeeper-9.9.9-engine-sources.tar.gz"
fails_naming "draft: asset named for another version fails" "tunnelkeeper-9.9.9-engine-sources.tar.gz: not a release asset" "$assets" draft "$v" "$d"

# Tags.
if out=$("$assets" version-from-tag "v$v") && [ "$out" = "$v" ]; then ok "tag v$v → $v"; else bad "tag v$v"; fi
for tag in "$v" "v$v-rc1" v9.9.9 "V$v" "vv$v" ""; do
  fails_naming "tag '$tag' refused" "tag '$tag' is not v$v" "$assets" version-from-tag "$tag"
done

[ "$fails" = 0 ] || { echo "release_assets_test: $fails failed"; exit 1; }
echo "release_assets_test: all passed"
