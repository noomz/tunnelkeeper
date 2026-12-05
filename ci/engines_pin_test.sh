#!/usr/bin/env bash
# packaging/engines-fetch.sh (sourced by packaging/linux/build.sh + packaging/macos/build.sh): the Engine
# bundle tarball must match its line in the pin file every run, fresh download or cache (SPEC §C.pkg, V12).
# No network: a fake bundle, engines_download replaced by a copy from a local "release" dir. macOS + Linux.
#
#   ci/engines_pin_test.sh
# Env: TK_PIN_REQUIRED=1 (release builds): no pin line for the current bundle id fails even when its
#   release is not published yet (otherwise only warned: see check 10). gh (authenticated) looks up the
#   release when the line is missing.
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fails=0
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fails=$((fails + 1)); }

id=engines-0123456789abcdef
# Fake repo: engines/hash.sh names the bundle; the pin file is per case.
repo=$t/repo
mkdir -p "$repo/engines"
printf '#!/bin/sh\necho %s\n' "${id#engines-}" >"$repo/engines/hash.sh"
chmod +x "$repo/engines/hash.sh"
# Fake bundle + "release" (tarball and its .sha256 asset).
mkdir -p "$t/b/$id/bin/linux-x64"
echo engine >"$t/b/$id/bin/linux-x64/openvpn"
release=$t/release
mkdir -p "$release"
# shellcheck source=packaging/engines-fetch.sh
. "$src/packaging/engines-fetch.sh"
(cd "$t/b/$id" && engines_sha256 bin/linux-x64/openvpn >SHA256SUMS)
tar -C "$t/b" -czf "$release/$id.tar.gz" "$id"
sum=$(engines_sha256 <"$release/$id.tar.gz" | cut -d' ' -f1)
printf '%s  %s\n' "$sum" "$id.tar.gz" >"$release/$id.tar.gz.sha256"
wrong=$(printf '%064d' 0)

downloads=$t/downloads
engines_download() { echo x >>"$downloads"; cp "$release/$1.tar.gz" "$release/$1.tar.gz.sha256" "$2/"; }
log() { printf '%s\n' "$*" >&2; }
die() { printf 'DIE %s\n' "$*" >&2; exit 1; }
n_downloads() { if [ -f "$downloads" ]; then wc -l <"$downloads" | tr -d ' '; else echo 0; fi; }

# run <case>: engines_bundle in a subshell with $t/<case>.pin; out in $t/out, exit code returned.
run() {
  local rc=0
  (engines_bundle "$t/$1.pin") >"$t/out" 2>"$t/err" || rc=$?
  return "$rc"
}
pin() { { echo "# comment  $id.tar.gz"; printf '%s\n' "$@"; } >"$t/$1.pin"; }
expect_fail() { # <check> <case> <stderr substring>
  if run "$2"; then bad "$1 (passed)"; cat "$t/err"; return; fi
  if grep -qF -- "$3" "$t/err"; then ok "$1"; else bad "$1 (no '$3' in: $(cat "$t/err"))"; fi
}

export TK_ENGINES_CACHE=$t/cache
unset TK_ENGINES TK_DEV_ENGINES
cache=$TK_ENGINES_CACHE/$id

# 1. Right pin, fresh download: unpacked bundle returned, SHA256SUMS checked.
pin right "$sum  $id.tar.gz" "$wrong  engines-ffffffffffffffff.tar.gz"
if run right && [ "$(cat "$t/out")" = "$cache/$id" ] && [ -f "$cache/$id/bin/linux-x64/openvpn" ]; then
  ok "right pin, fresh download: passes ($(n_downloads) download)"
else bad "right pin, fresh download"; cat "$t/err"; fi
# 2. Right pin, cached: no download, tarball re-checked, tree unpacked afresh.
echo tampered >"$cache/$id/bin/linux-x64/openvpn"
if run right && [ "$(n_downloads)" = 1 ] && [ "$(cat "$cache/$id/bin/linux-x64/openvpn")" = engine ]; then
  ok "right pin, cached tarball: passes without a download; unpacked tree replaced from the tarball"
else bad "right pin, cached"; cat "$t/err"; fi
# 3. Cached tarball modified after a good run → fail (no silent re-download).
printf '\0' >>"$cache/$id.tar.gz"
expect_fail "cached tarball modified after a good run: fails" right "cached $cache/$id.tar.gz has sha256"
if [ "$(n_downloads)" = 1 ]; then ok "  ... and nothing downloaded again"; else bad "  ... re-downloaded"; fi
rm -rf "$TK_ENGINES_CACHE"
# 4. Wrong pin → fail; the bad download is not kept.
pin wrong "$wrong  $id.tar.gz"
expect_fail "wrong pin: fails" wrong "pinned $wrong"
if [ ! -e "$cache/$id.tar.gz" ]; then ok "  ... and the refused tarball is not cached"; else bad "  ... refused tarball cached"; fi
# 5. No line for the id → fail with the command that adds it.
pin missing "$sum  engines-ffffffffffffffff.tar.gz"
expect_fail "no pinned line: fails" missing "packaging/engines-pin.sh $id"
# 6. Two different lines for the id → fail.
pin twice "$sum  $id.tar.gz" "$wrong  $id.tar.gz"
expect_fail "two different lines for the id: fails" twice "more than one sha256"
# 7. Release .sha256 disagreeing with a right pin → fail (release changed after pinning).
cp "$release/$id.tar.gz.sha256" "$t/sha.keep"
printf '%s  %s\n' "$wrong" "$id.tar.gz" >"$release/$id.tar.gz.sha256"
rm -rf "$TK_ENGINES_CACHE"
expect_fail "release .sha256 differs from the pin: fails" right "its .sha256 says $wrong"
cp "$t/sha.keep" "$release/$id.tar.gz.sha256"
# 8. Bundle's own SHA256SUMS broken → fail.
mkdir -p "$t/b2" && tar -C "$t/b2" -xzf "$release/$id.tar.gz"
echo other >"$t/b2/$id/bin/linux-x64/openvpn"
tar -C "$t/b2" -czf "$t/b2.tar.gz" "$id"
cp "$release/$id.tar.gz" "$t/tgz.keep"
cp "$t/b2.tar.gz" "$release/$id.tar.gz"
b2=$(engines_sha256 <"$t/b2.tar.gz" | cut -d' ' -f1)
printf '%s  %s\n' "$b2" "$id.tar.gz" >"$release/$id.tar.gz.sha256"
pin b2 "$b2  $id.tar.gz"
rm -rf "$TK_ENGINES_CACHE"
expect_fail "bundle SHA256SUMS mismatch: fails" b2 "SHA256SUMS"
cp "$t/tgz.keep" "$release/$id.tar.gz"
cp "$t/sha.keep" "$release/$id.tar.gz.sha256"
# 9. TK_ENGINES without TK_DEV_ENGINES=1 → fail; with it → passes, says NOT FOR RELEASE.
mkdir -p "$t/dev"
export TK_ENGINES=$t/dev
expect_fail "TK_ENGINES without TK_DEV_ENGINES=1: fails" right "TK_DEV_ENGINES=1"
export TK_DEV_ENGINES=1
if run right && [ "$(cat "$t/out")" = "$t/dev" ] && grep -q "NOT FOR RELEASE" "$t/err"; then
  ok "TK_ENGINES with TK_DEV_ENGINES=1: passes, warns NOT FOR RELEASE"
else bad "TK_ENGINES with TK_DEV_ENGINES=1"; cat "$t/err"; fi
unset TK_ENGINES TK_DEV_ENGINES

# 10. The real pin file pins the bundle id engines/hash.sh names now. A PR that changes engines/** cannot
# have that line yet (the engines workflow publishes engines-<hash> only after the merge; then
# packaging/engines-pin.sh adds the line): no line + no release yet → loud warning, not a failure.
# Fails: a malformed or duplicated line; no line while the release exists; no line and the release
# cannot be looked up (gh missing, not authenticated, network); no line with TK_PIN_REQUIRED=1 (release).
release_state() { # <id> → found | missing | unknown: <why>
  local r=${GITHUB_REPOSITORY:-noomz/tunnelkeeper} out
  command -v gh >/dev/null || { echo "unknown: no gh"; return; }
  # The repo must be visible first: on a private repo a token that cannot see it gets "not found" too.
  out=$(gh api "repos/$r" --jq .full_name 2>&1) || { echo "unknown: gh cannot see $r: $out"; return; }
  if out=$(gh release view "$1" -R "$r" --json tagName 2>&1); then echo found
  elif [ "$out" = "release not found" ]; then echo missing
  else echo "unknown: $out"; fi
}
# pin_check <pin file> <id>: prints one message; returns 0 pinned, 1 fail, 2 warn.
pin_check() {
  local lines n st
  lines=$(awk -v f="$2.tar.gz" '$1 !~ /^#/ && $2 == f' "$1")
  n=$(printf '%s' "$lines" | grep -c . || true)
  if [ "$n" -gt 1 ]; then echo "$1 has $n lines for $2.tar.gz"; return 1; fi
  if [ "$n" = 1 ]; then
    if printf '%s\n' "$lines" | grep -Eqx "[0-9a-f]{64}  $2\.tar\.gz"; then echo "$1 pins $2"; return 0; fi
    echo "$1: malformed line for $2.tar.gz: $lines"
    return 1
  fi
  if [ "${TK_PIN_REQUIRED:-}" = 1 ]; then echo "$1 has no line for $2 (TK_PIN_REQUIRED=1)"; return 1; fi
  st=$(release_state "$2")
  case $st in
    found) echo "$1 has no line for $2, but release $2 exists: packaging/engines-pin.sh $2, then commit"; return 1 ;;
    missing)
      echo "$1 has no line for $2 and release $2 does not exist yet (engines/** changed?)." \
        "Expected on a PR that changes engines/**: after the merge the engines workflow publishes $2;" \
        "then run packaging/engines-pin.sh $2 and commit the pin. Until then packaging/*/build.sh fails."
      return 2
      ;;
    *) echo "$1 has no line for $2, and whether release $2 exists is unknown ($st)"; return 1 ;;
  esac
}
real_id=engines-$("$src/engines/hash.sh")
rc=0
msg=$(pin_check "$src/packaging/engines.sha256" "$real_id") || rc=$?
case $rc in
  0) ok "$msg" ;;
  2)
    printf 'WARN %s\n' "$msg" >&2
    [ -z "${GITHUB_ACTIONS:-}" ] || echo "::warning title=engines pin::$msg"
    ok "packaging/engines.sha256: no pin for $real_id yet, release not published (warned above)"
    ;;
  *) bad "$msg" ;;
esac

# 11. pin_check itself, with the release lookup stubbed.
pc() { # <check> <want rc> <release state> [TK_PIN_REQUIRED] <pin lines...>
  local name=$1 want=$2 req=$4 got=0
  stub_state=$3 # global: pin_check's own locals would shadow a local of this function
  shift 4
  pin pc "$@"
  msg=$(release_state() { echo "$stub_state"; }; TK_PIN_REQUIRED=$req pin_check "$t/pc.pin" "$id") || got=$?
  if [ "$got" = "$want" ]; then ok "pin_check: $name ($msg)"; else bad "pin_check: $name (rc $got, want $want: $msg)"; fi
}
pc "one good line → pinned" 0 missing "" "$sum  $id.tar.gz"
pc "no line, release not published → warn" 2 missing "" "$sum  engines-ffffffffffffffff.tar.gz"
pc "no line, release not published, TK_PIN_REQUIRED=1 → fail" 1 missing 1 "$sum  engines-ffffffffffffffff.tar.gz"
pc "no line, release exists → fail" 1 found "" "$sum  engines-ffffffffffffffff.tar.gz"
pc "no line, release lookup failed → fail" 1 "unknown: no gh" ""
pc "63-hex line → fail (not 'missing')" 1 missing "" "${sum:1}  $id.tar.gz"
pc "uppercase hex line → fail" 1 missing "" "$(printf '%s' "$sum" | tr a-f A-F)  $id.tar.gz"
pc "two identical lines → fail" 1 missing "" "$sum  $id.tar.gz" "$sum  $id.tar.gz"
pc "two different lines → fail" 1 missing "" "$sum  $id.tar.gz" "$wrong  $id.tar.gz"

[ "$fails" = 0 ] || { echo "engines_pin_test: $fails failed"; exit 1; }
echo "engines_pin_test: all passed"
