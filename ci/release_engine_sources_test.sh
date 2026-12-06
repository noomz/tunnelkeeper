#!/usr/bin/env bash
# Test of packaging/release/engine-sources.sh (T36) against a fake pinned Engine bundle: a throwaway repo
# (the script + packaging/engines-fetch.sh, a fake engines/hash.sh and pin file) and a pre-seeded
# TK_ENGINES_CACHE, so engines-fetch.sh takes its cached path (pin checked, no download). macOS + Linux.
#
#   ci/release_engine_sources_test.sh
# shellcheck disable=SC2015  # "cmd && ok || bad": ok never fails
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fails=0
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fails=$((fails + 1)); }
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

id=engines-0123456789abcdef
v=0.1.0
repo=$t/repo
mkdir -p "$repo/engines" "$repo/packaging/release"
printf '[workspace.package]\nversion = "%s"\n' "$v" >"$repo/Cargo.toml"
printf '#!/bin/sh\necho %s\n' "${id#engines-}" >"$repo/engines/hash.sh"
chmod +x "$repo/engines/hash.sh"
cp "$src/packaging/engines-fetch.sh" "$repo/packaging/"
cp "$src/packaging/release/engine-sources.sh" "$repo/packaging/release/"
script=$repo/packaging/release/engine-sources.sh
export TK_ENGINES_CACHE=$t/cache SOURCE_DATE_EPOCH=1700000000
unset TK_ENGINES TK_DEV_ENGINES

# mkbundle [mutation]: fake bundle → cached tarball + pin line. Mutations: no-patches, no-source,
# no-sig, unlisted.
mkbundle() {
  local b=$t/b/$id
  rm -rf "$t/b" "$TK_ENGINES_CACHE"
  mkdir -p "$b/bin/linux-x64" "$b/sources" "$b/patches/foo" "$b/scripts/keys" "$TK_ENGINES_CACHE/$id"
  echo engine >"$b/bin/linux-x64/openvpn"
  echo foo >"$b/sources/foo-1.0.tar.gz"
  echo sig >"$b/sources/foo-1.0.tar.gz.asc"
  echo bar >"$b/sources/bar-2.tar.xz"
  echo patch >"$b/patches/foo/0001-fix.patch"
  echo build >"$b/scripts/build.sh"
  echo key >"$b/scripts/keys/foo.gpg"
  {
    echo "# name version os url sha256 sig licence-files spdx"
    echo "foo 1.0 all https://example.invalid/d/foo-1.0.tar.gz $(printf '%064d' 1) .asc COPYING GPL-2.0-only"
    echo "bar 2   linux https://example.invalid/bar-2.tar.xz $(printf '%064d' 2) - LICENSE MIT"
  } >"$b/scripts/engines.lock"
  echo "licence texts" >"$b/THIRD-PARTY-LICENSES.engines"
  case ${1:-} in
    no-patches) rm -rf "$b/patches" ;;
    no-source) rm "$b/sources/bar-2.tar.xz" ;;
    no-sig) rm "$b/sources/foo-1.0.tar.gz.asc" ;;
  esac
  (cd "$b" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do sha "$f"; done) >"$b/SHA256SUMS"
  [ "${1:-}" != unlisted ] || echo extra >"$b/scripts/check.sh"
  tar -C "$t/b" -czf "$TK_ENGINES_CACHE/$id/$id.tar.gz" "$id"
  printf '%s  %s\n' "$(sha <"$TK_ENGINES_CACHE/$id/$id.tar.gz" | cut -d' ' -f1)" "$id.tar.gz" >"$repo/packaging/engines.sha256"
}
fails_with() { # <check> <stderr substring> <args...>
  local name=$1 want=$2
  shift 2
  if "$script" "$@" >"$t/out" 2>"$t/err"; then bad "$name (passed)"; return; fi
  if grep -qF -- "$want" "$t/err"; then ok "$name"; else bad "$name (no '$want' in: $(cat "$t/err"))"; fi
}

# 1. Positive.
mkbundle
name=tunnelkeeper-$v-engine-sources
if out=$("$script" "$v" "$t/out1" 2>"$t/err") && [ "$out" = "$t/out1/$name.tar.gz" ] && [ -s "$out" ]; then
  ok "builds $name.tar.gz from the pinned bundle"
else bad "positive run"; cat "$t/err"; fi
want="$name/
$name/SOURCES.sha256
$name/THIRD-PARTY-LICENSES.engines
$name/patches/
$name/patches/foo/
$name/patches/foo/0001-fix.patch
$name/scripts/
$name/scripts/build.sh
$name/scripts/engines.lock
$name/scripts/keys/
$name/scripts/keys/foo.gpg
$name/sources/
$name/sources/bar-2.tar.xz
$name/sources/foo-1.0.tar.gz
$name/sources/foo-1.0.tar.gz.asc"
got=$(tar -tzf "$t/out1/$name.tar.gz" | sed 's|/*$|&|' | LC_ALL=C sort)
[ "$got" = "$want" ] && ok "tarball holds sources/, patches/, scripts/, licences, SOURCES.sha256 (no bin/)" \
  || { bad "tarball listing"; printf '%s\n' "$got"; }
mkdir -p "$t/x" && tar -C "$t/x" -xzf "$t/out1/$name.tar.gz"
grep -q "Engine bundle $id (release tarball sha256 $(awk '{ print $1 }' "$repo/packaging/engines.sha256"))" "$t/x/$name/SOURCES.sha256" \
  && ok "SOURCES.sha256 names the bundle id and its pinned sha256" || bad "SOURCES.sha256 header"
[ "$(grep -v '^#' "$t/x/$name/SOURCES.sha256")" = "$(grep -v -e '^[0-9a-f]*  bin/' "$t/b/$id/SHA256SUMS" | LC_ALL=C sort -k2)" ] \
  && ok "SOURCES.sha256 lines = the bundle's SHA256SUMS lines for the packed files" || { bad "SOURCES.sha256 lines"; cat "$t/x/$name/SOURCES.sha256"; }
"$script" "$v" "$t/out2" >/dev/null 2>"$t/err" || { bad "second run"; cat "$t/err"; }
[ "$(sha <"$t/out1/$name.tar.gz")" = "$(sha <"$t/out2/$name.tar.gz")" ] && ok "two runs give the same bytes ($(tar --version | head -1))" \
  || bad "two runs give the same bytes"
tar -tvzf "$t/out1/$name.tar.gz" | awk '{ o = ($2 ~ /\//) ? $2 : $3 "/" $4 } o !~ /^(root\/root|0\/0)$/ { exit 1 }' && ok "every entry owned by root/root (0/0)" \
  || { bad "owner"; tar -tvzf "$t/out1/$name.tar.gz"; }

# 2. Refusals.
mkbundle no-patches
fails_with "bundle without patches/ fails" "bundle $id has no patches/" "$v" "$t/o"
mkbundle no-source
fails_with "source named in engines.lock missing fails" "sources/bar-2.tar.xz (scripts/engines.lock) is missing" "$v" "$t/o"
mkbundle no-sig
fails_with "signature named in engines.lock missing fails" "sources/foo-1.0.tar.gz.asc (scripts/engines.lock) is missing" "$v" "$t/o"
mkbundle unlisted
fails_with "file without a SHA256SUMS line fails" "scripts/check.sh has no line in its SHA256SUMS" "$v" "$t/o"
mkbundle
printf '%064d  %s\n' 0 "$id.tar.gz" >"$repo/packaging/engines.sha256"
fails_with "cached bundle not matching the pin fails" "pinned $(printf '%064d' 0)" "$v" "$t/o"
mkbundle
fails_with "version not the workspace version fails" "version '9.9.9' is not the workspace version" 9.9.9 "$t/o"
TK_ENGINES=$t/b/$id TK_DEV_ENGINES=1 fails_with "TK_ENGINES dev bundle refused" "pinned bundle only" "$v" "$t/o"
# gzip fails while writing (decompression, which GNU tar -x needs, still works): nothing left behind.
mkbundle
mkdir -p "$t/stub" "$t/og"
real_gzip=$(command -v gzip)
printf '#!/bin/sh\ncase " $* " in *" -d "* | *" -dc "* | *" -cd "*) exec %s "$@" ;; esac\necho "gzip stub: refusing $*" >&2\nexit 1\n' "$real_gzip" >"$t/stub/gzip"
chmod +x "$t/stub/gzip"
echo old >"$t/og/$name.tar.gz"
if PATH="$t/stub:$PATH" "$script" "$v" "$t/og" >/dev/null 2>"$t/err"; then bad "gzip failure fails (passed)"
elif [ -z "$(ls -A "$t/og")" ] && grep -q 'gzip stub: refusing' "$t/err"; then ok "gzip failure: fails, no .tmp and no tarball (old one removed too) left"
else bad "gzip failure left: $(ls -A "$t/og")"; cat "$t/err"; fi
[ ! -e "$t/o/$name.tar.gz" ] && ok "no tarball left by any refused run" || bad "a refused run left $t/o/$name.tar.gz"

[ "$fails" = 0 ] || { echo "release_engine_sources_test: $fails failed"; exit 1; }
echo "release_engine_sources_test: all passed"
