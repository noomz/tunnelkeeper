#!/usr/bin/env bash
# packaging/macos/build.sh test-only update override (T64): TK_TEST_UPDATES_FEED +
# TK_TEST_UPDATES_ACCOUNT are refused before anything is fetched or built when half set, with
# TK_NOTARY_PROFILE, with a non-https feed, or with the production feed; a test dmg name is refused by
# cask.sh and dmg-check.sh. Builds nothing, needs no keychain. macOS.
#
#   ci/macos_build_override_test.sh
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
[ "$(uname -s)" = Darwin ] || { echo "macos_build_override_test: needs macOS" >&2; exit 2; }
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fails=0
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fails=$((fails + 1)); }
prod_feed=$(plutil -extract SUFeedURL raw -o - "$src/crates/tunnelkeeper-gui/macos/Info.plist")
feed=https://127.0.0.1:8443/appcast.xml

# build.sh with only the given env (plus PATH/HOME); TK_SIGN_IDENTITY unset, so a run that passes the
# override checks stops at the next one: "set TK_SIGN_IDENTITY". Nothing is built either way.
build() { env -i PATH="$PATH" HOME="$t" "$@" "$src/packaging/macos/build.sh" >"$t/out" 2>&1; }
expect_refused() { # <name> <message part> <env...>
  local name=$1 msg=$2
  shift 2
  if build "$@"; then bad "$name: build.sh exited 0"
  elif grep -qF -- "$msg" "$t/out"; then ok "$name"
  else bad "$name: want '$msg', got: $(tr '\n' ' ' <"$t/out")"; fi
}

expect_refused "feed without account" "go together" TK_TEST_UPDATES_FEED=$feed
expect_refused "account without feed" "go together" TK_TEST_UPDATES_ACCOUNT=some-account
expect_refused "with TK_NOTARY_PROFILE" "never notarized" \
  TK_TEST_UPDATES_FEED=$feed TK_TEST_UPDATES_ACCOUNT=some-account TK_NOTARY_PROFILE=some-profile
expect_refused "http feed" "must be an https URL" \
  TK_TEST_UPDATES_FEED=http://127.0.0.1:8080/appcast.xml TK_TEST_UPDATES_ACCOUNT=some-account
expect_refused "https without host" "must be an https URL" \
  TK_TEST_UPDATES_FEED=https:// TK_TEST_UPDATES_ACCOUNT=some-account
expect_refused "production feed" "is the production feed" \
  TK_TEST_UPDATES_FEED="$prod_feed" TK_TEST_UPDATES_ACCOUNT=some-account
# Positive controls: a well-formed pair, and no override, both pass to the identity check.
expect_refused "well-formed pair passes the override checks" "set TK_SIGN_IDENTITY" \
  TK_TEST_UPDATES_FEED=$feed TK_TEST_UPDATES_ACCOUNT=some-account
expect_refused "no override passes too" "set TK_SIGN_IDENTITY"

# The test dmg never goes into the cask or through the release check (by name, before any file read).
if "$src/packaging/macos/cask.sh" "$t/Tunnelkeeper-0.1.1-arm64-test.dmg" >"$t/out" 2>&1; then
  bad "cask.sh took a -test dmg"
else ok "cask.sh refuses a -test dmg"; fi
if TK_TEAM_ID=X "$src/packaging/release/dmg-check.sh" 0.1.1 "$t/Tunnelkeeper-0.1.1-arm64-test.dmg" >"$t/out" 2>&1; then
  bad "dmg-check.sh took a -test dmg"
elif grep -qF "is not Tunnelkeeper-0.1.1-arm64.dmg" "$t/out"; then ok "dmg-check.sh refuses a -test dmg by name"
else bad "dmg-check.sh: $(tr '\n' ' ' <"$t/out")"; fi

[ "$fails" = 0 ] || { echo "macos_build_override_test: $fails failed"; exit 1; }
echo "macos_build_override_test: ok"
