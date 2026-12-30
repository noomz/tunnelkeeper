#!/usr/bin/env bash
# macOS release packaging (SPEC §C.pkg, T34): Tunnelkeeper.app with the bundled Engines, signed
# inside-out, in a .dmg; notarized + stapled (app first, then dmg) when a notarytool profile is set.
# Run as a user on an arm64 Mac (Engines are arm64 only). Never rebuilds Engines: they come from the
# named bundle release engines-<hash> (§C.pkg), checked against the sha256 pinned in
# packaging/engines.sha256 and its SHA256SUMS.
#
#   packaging/macos/build.sh
#
# Env:
#   TK_SIGN_IDENTITY   codesign identity: Developer ID Application for release; CI uses one throwaway
#                      self-signed identity for every binary (V12 needs one leaf). Required.
#   TK_SIGN_KEYCHAIN   keychain holding the identity (optional).
#   TK_NO_TIMESTAMP=1  sign with --timestamp=none (offline / self-signed CI).
#   TK_NOTARY_PROFILE  notarytool keychain profile (xcrun notarytool store-credentials <name>).
#                      Unset → dmg built but not notarized, said on the last line.
#   TK_ENGINES_CACHE   Engine bundle cache (default ~/.cache/tunnelkeeper-engines): the release
#                      tarball, checked against packaging/engines.sha256 on every run.
#   TK_ENGINES         Engines dir holding openvpn, openconnect, charon instead of the pinned release
#                      bundle: dev builds only, needs TK_DEV_ENGINES=1; the last line then says
#                      NOT FOR RELEASE.
#   TK_DEV_ENGINES=1   dev build: dmg named Tunnelkeeper-<version>-arm64-dev.dmg (packaging/macos/cask.sh
#                      refuses it); refused together with TK_NOTARY_PROFILE (a dev build is never notarized).
#   TK_OUT             output dir (default target/release/macos).
#   TK_PYTHON          Python >= 3.11 for dmgbuild (default python3).
#   TK_DMGBUILD_CACHE  venv cache for dmgbuild (default ~/.cache/tunnelkeeper-dmgbuild), one venv per
#                      packaging/macos/dmg/requirements.txt hash.
#   TK_SPARKLE_CACHE   Sparkle tarball cache (default ~/.cache/tunnelkeeper-sparkle), checked against the
#                      version + sha256 pinned in packaging/macos/sparkle-fetch.sh on every run (T62).
#   TK_SPARKLE_ACCOUNT login keychain account of the Sparkle EdDSA key that signs the appcast (T63).
#                      Required with TK_NOTARY_PROFILE: its public key must be SUPublicEDKey in
#                      crates/tunnelkeeper-gui/macos/Info.plist, else no release could ever be signed.
#   TK_TEST_UPDATES_FEED, TK_TEST_UPDATES_ACCOUNT
#                      test builds only (T64): the built app's SUFeedURL becomes this https feed and its
#                      SUPublicEDKey the public key of this login keychain account. Both or neither; the
#                      feed must not be the tracked one, the key must not be the tracked one; refused
#                      together with TK_NOTARY_PROFILE. dmg named Tunnelkeeper-<version>-arm64[-dev]-test.dmg
#                      (cask.sh and dmg-check.sh refuse it); the last line says NOT FOR RELEASE.
# Output: $TK_OUT/Tunnelkeeper.app, $TK_OUT/Tunnelkeeper-<version>-arm64[-dev][-test].dmg
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
log() { printf '== package: %s\n' "$*" >&2; }
die() { printf 'package: FAIL. %s\n' "$*" >&2; exit 1; }

dev=
if [ "${TK_DEV_ENGINES:-}" = 1 ]; then
  [ -z "${TK_NOTARY_PROFILE:-}" ] || die "TK_DEV_ENGINES=1 with TK_NOTARY_PROFILE: a dev build is never notarized (unset one)"
  dev=-dev
fi
src_plist=$repo/crates/tunnelkeeper-gui/macos/Info.plist
# Test-only update feed + key (T64). Checked before anything is fetched or built.
test_upd=
if [ -n "${TK_TEST_UPDATES_FEED:-}${TK_TEST_UPDATES_ACCOUNT:-}" ]; then
  [ -n "${TK_TEST_UPDATES_FEED:-}" ] && [ -n "${TK_TEST_UPDATES_ACCOUNT:-}" ] \
    || die "TK_TEST_UPDATES_FEED and TK_TEST_UPDATES_ACCOUNT go together (set both or neither)"
  [ -z "${TK_NOTARY_PROFILE:-}" ] \
    || die "TK_TEST_UPDATES_* with TK_NOTARY_PROFILE: a test-feed build is never notarized (unset one)"
  case $TK_TEST_UPDATES_FEED in
    https://?*) ;;
    *) die "TK_TEST_UPDATES_FEED must be an https URL (the GUI refuses any other feed)" ;;
  esac
  [ "$TK_TEST_UPDATES_FEED" != "$(plutil -extract SUFeedURL raw -o - "$src_plist")" ] \
    || die "TK_TEST_UPDATES_FEED is the production feed: a test build takes its own feed"
  test_upd=-test
fi
: "${TK_SIGN_IDENTITY:?set TK_SIGN_IDENTITY to a codesign identity}"
[ "$(uname -s)-$(uname -m)" = Darwin-arm64 ] || die "needs an arm64 Mac"
# tauri.conf.json bundle.macOS.files names ../../target/release/tunnelkeeper.
[ -z "${CARGO_TARGET_DIR:-}" ] || [ "$CARGO_TARGET_DIR" = "$repo/target" ] \
  || die "CARGO_TARGET_DIR must be unset (bundle files point into $repo/target)"
out=${TK_OUT:-$repo/target/release/macos}
platform=macos-arm64
engines_names=(openvpn openconnect charon)
ts=--timestamp
[ "${TK_NO_TIMESTAMP:-}" = 1 ] && ts=--timestamp=none
kc=()
[ -n "${TK_SIGN_KEYCHAIN:-}" ] && kc=(--keychain "$TK_SIGN_KEYCHAIN")
sign() { codesign -f -s "$TK_SIGN_IDENTITY" ${kc[@]+"${kc[@]}"} "$ts" "$@"; }

# shellcheck source=packaging/engines-fetch.sh
. "$repo/packaging/engines-fetch.sh"
# shellcheck source=packaging/macos/sparkle-fetch.sh
. "$repo/packaging/macos/sparkle-fetch.sh"
# Release bundle engines-<hash>, tarball pinned in packaging/engines.sha256, then its SHA256SUMS
# (engines-fetch.sh). TK_ENGINES (dev only) is already the Engines dir.
engines() {
  local dir
  dir=$(engines_bundle "$repo/packaging/engines.sha256") || exit 1 # no errexit inside $(engines)
  if [ -n "${TK_ENGINES:-}" ]; then echo "$dir"; else echo "$dir/bin/$platform"; fi
}
nfr=
[ -z "${TK_ENGINES:-}" ] || nfr="; Engines from TK_ENGINES, unpinned: NOT FOR RELEASE"
[ -z "$test_upd" ] || nfr="$nfr; test update feed + key (TK_TEST_UPDATES_*): NOT FOR RELEASE"

leaf() { # sha256 of the leaf certificate codesign recorded on $1
  local d sum
  d=$(mktemp -d)
  (cd "$d" && codesign -d --extract-certificates=c "$1" 2>/dev/null) || true
  [ -s "$d/c0" ] || die "no certificate on $1 (unsigned or ad-hoc)"
  sum=$(shasum -a 256 < "$d/c0" | cut -d' ' -f1)
  rm -rf "$d"
  echo "$sum"
}

# minos of every Mach-O ≤ LSMinimumSystemVersion (B1: nothing may ask for more than the bundle).
minos_check() {
  local app=$1 min f v
  min=$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$app/Contents/Info.plist")
  for f in "$app"/Contents/MacOS/* "$app"/Contents/Helpers/* "$fwb/Sparkle" "$fwb/Autoupdate" \
    "$fwb/Updater.app/Contents/MacOS/Updater"; do
    v=$(vtool -show-build "$f" | awk '$1=="minos"{print $2; exit}')
    [ -n "$v" ] || die "no minos in $f"
    [ "$(printf '%s\n%s\n' "$v" "$min" | sort -V | tail -1)" = "$min" ] \
      || die "$f minos $v > LSMinimumSystemVersion $min"
    echo "minos $v  ${f#"$app"/}" >&2
  done
}

# dmgbuild (hash-pinned, packaging/macos/dmg/requirements.txt) writes the dmg window layout without
# Finder, so this runs headless (T47). Sets $dmgbuild.
dmgbuild_venv() {
  local req=$repo/packaging/macos/dmg/requirements.txt py=${TK_PYTHON:-python3} v
  "$py" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null \
    || die "dmgbuild needs Python >= 3.11 ($py: $("$py" --version 2>&1)); set TK_PYTHON"
  v=${TK_DMGBUILD_CACHE:-$HOME/.cache/tunnelkeeper-dmgbuild}/$(shasum -a 256 < "$req" | cut -c1-16)
  if [ ! -x "$v/bin/dmgbuild" ]; then
    rm -rf "$v"
    "$py" -m venv "$v"
    "$v/bin/python" -m pip install --quiet --disable-pip-version-check --require-hashes --no-deps \
      --only-binary=:all: -r "$req" >&2 || { rm -rf "$v"; die "dmgbuild install failed"; }
  fi
  dmgbuild=$v/bin/dmgbuild
}

# The window layout made it into the image: .DS_Store, background, both icons (T47).
dmg_check() {
  local mnt bad=
  mnt=$(mktemp -d)
  hdiutil attach -quiet -nobrowse -readonly -noautoopen -mountpoint "$mnt" "$1"
  [ -s "$mnt/.DS_Store" ] || bad="no .DS_Store"
  [ -s "$mnt/.background.tiff" ] || bad="$bad no .background.tiff" # dmgbuild 2 puts it at the root
  [ -d "$mnt/Tunnelkeeper.app" ] || bad="$bad no Tunnelkeeper.app"
  [ "$(readlink "$mnt/Applications")" = /Applications ] || bad="$bad no Applications link"
  hdiutil detach -quiet "$mnt"
  rmdir "$mnt"
  [ -z "$bad" ] || die "dmg layout:$bad"
  echo "dmg layout: .DS_Store, background, app, Applications link" >&2
}

notarize() { # <file> <what>
  local res id
  log "notarize $2"
  res=$(xcrun notarytool submit "$1" --keychain-profile "$TK_NOTARY_PROFILE" --wait --output-format json) \
    || die "notarytool submit $2: $res"
  id=$(printf '%s' "$res" | plutil -extract id raw -o - - 2>/dev/null || true)
  if [ "$(printf '%s' "$res" | plutil -extract status raw -o - - 2>/dev/null)" != Accepted ]; then
    [ -n "$id" ] && xcrun notarytool log "$id" --keychain-profile "$TK_NOTARY_PROFILE" >&2 || true
    die "notarization of $2: $res"
  fi
  echo "notarized $2: $id" >&2
}

eng=$(engines)
for n in "${engines_names[@]}"; do [ -f "$eng/$n" ] || die "no Engine $eng/$n"; done
sp=$(sparkle_dir) || exit 1 # no errexit inside $(sparkle_dir)
trap 'rm -rf "$sp"' EXIT

# A notarized build is a release: the release box must hold the private key for the shipped public key.
if [ -n "${TK_NOTARY_PROFILE:-}" ]; then
  : "${TK_SPARKLE_ACCOUNT:?set TK_SPARKLE_ACCOUNT (Sparkle key account in the login keychain) for a notarized build}"
  want_key=$(plutil -extract SUPublicEDKey raw -o - "$src_plist")
  got_key=$("$sp/bin/generate_keys" --account "$TK_SPARKLE_ACCOUNT" -p) \
    || die "no Sparkle key for TK_SPARKLE_ACCOUNT in the login keychain"
  [ "$got_key" = "$want_key" ] || die "Sparkle key of TK_SPARKLE_ACCOUNT is not SUPublicEDKey in $src_plist"
fi
if [ -n "$test_upd" ]; then
  test_key=$("$sp/bin/generate_keys" --account "$TK_TEST_UPDATES_ACCOUNT" -p) \
    || die "no Sparkle key for TK_TEST_UPDATES_ACCOUNT in the login keychain"
  [ "$test_key" != "$(plutil -extract SUPublicEDKey raw -o - "$src_plist")" ] \
    || die "TK_TEST_UPDATES_ACCOUNT holds the production key: a test build takes a test key"
fi

log "build (B1: plain cargo build, then tauri bundle only)"
# tauri build exports MACOSX_DEPLOYMENT_TARGET; with Xcode 27.2 ld any value >= 15.0 breaks proc-macro
# dylibs (B1). Plain cargo build leaves it unset; LSMinimumSystemVersion (26.0) gates launch.
unset MACOSX_DEPLOYMENT_TARGET
# Panic messages and debug strings carry source paths: no home directory of the build machine in them
# (V54). rustc takes the last prefix that matches; cargo reads this variable before RUSTFLAGS.
rustflags=${CARGO_ENCODED_RUSTFLAGS:-$(printf '%s' "${RUSTFLAGS:-}" | tr -s ' ' '\037')}
for m in "$HOME=/build" "$(rustc --print sysroot)=/rust" "${CARGO_HOME:-$HOME/.cargo}=/cargo" "$repo=/src"; do
  rustflags=${rustflags:+$rustflags$'\037'}--remap-path-prefix=$m
done
export CARGO_ENCODED_RUSTFLAGS=$rustflags
cargo build --release --locked --manifest-path "$repo/Cargo.toml" -p tunnelkeeper
cargo build --release --locked --manifest-path "$repo/Cargo.toml" -p tunnelkeeper-gui --features tauri/custom-protocol
(cd "$repo/crates/tunnelkeeper-gui" && cargo tauri bundle --bundles app --no-sign)
built=$repo/target/release/bundle/macos/Tunnelkeeper.app
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$built/Contents/Info.plist")

rm -rf "$out"; mkdir -p "$out"
app=$out/Tunnelkeeper.app
dmg=$out/Tunnelkeeper-$version-arm64$dev$test_upd.dmg
ditto "$built" "$app"
if [ -n "$test_upd" ]; then
  log "test update feed + key → Info.plist (TK_TEST_UPDATES_*): NOT FOR RELEASE"
  plutil -replace SUFeedURL -string "$TK_TEST_UPDATES_FEED" "$app/Contents/Info.plist"
  plutil -replace SUPublicEDKey -string "$test_key" "$app/Contents/Info.plist"
fi

log "Engines → Contents/Helpers"
mkdir -p "$app/Contents/Helpers"
for n in "${engines_names[@]}"; do install -m 0755 "$eng/$n" "$app/Contents/Helpers/$n"; done

log "Sparkle $sparkle_version → Contents/Frameworks (XPC services dropped: the app is not sandboxed)"
fw=$app/Contents/Frameworks/Sparkle.framework
fwb=$fw/Versions/B
mkdir -p "$app/Contents/Frameworks"
ditto "$sp/Sparkle.framework" "$fw"
rm -rf "$fwb/XPCServices" "$fw/XPCServices"
# Strict signing refuses Finder info / resource forks; downloaded copies carry extended attributes.
xattr -cr "$app"

log "sign inside-out (no --deep, hardened runtime, no entitlements)"
for n in "${engines_names[@]}"; do
  sign --options runtime -i "space.noomz.tunnelkeeper.engine.$n" "$app/Contents/Helpers/$n"
done
sign --options runtime -i space.noomz.tunnelkeeper.cli "$app/Contents/MacOS/tunnelkeeper"
# Sparkle's documented order; its own signatures (and Autoupdate's entitlement) are replaced.
sign --options runtime "$fwb/Autoupdate"
sign --options runtime "$fwb/Updater.app"
sign --options runtime "$fw"
sign --options runtime "$app"

log "verify"
codesign --verify --strict --verbose=2 "$app"
want=$(leaf "$app")
[ "$(ls "$app/Contents/Frameworks")" = Sparkle.framework ] || die "Contents/Frameworks holds more than Sparkle.framework"
[ -z "$(find "$fw" -name '*.xpc' -o -name XPCServices)" ] || die "Sparkle XPC services left in $fw"
for f in "$app"/Contents/MacOS/* "$app"/Contents/Helpers/* "$fw" "$fwb/Autoupdate" "$fwb/Updater.app"; do
  codesign --verify --strict "$f"
  [ "$(leaf "$f")" = "$want" ] || die "${f#"$app"/}: leaf certificate differs from the app's (V12)"
  [ -z "$(codesign -d --entitlements - --xml "$f" 2>/dev/null)" ] || die "${f#"$app"/} has entitlements"
  flags=$(codesign -d --verbose=2 "$f" 2>&1)
  [[ $flags == *"flags="*"(runtime)"* ]] || die "${f#"$app"/}: no hardened runtime"
done
minos_check "$app"
for f in "$app/Contents/MacOS/tunnelkeeper" "$app/Contents/MacOS/tunnelkeeper-gui" "$app"/Contents/Helpers/*; do
  ! LC_ALL=C grep -qaF "$HOME/" "$f" || die "${f#"$app"/} holds the home directory of this machine (V54)"
done
"$repo/ci/binary_link_check.sh" "$app/Contents/MacOS/tunnelkeeper" "$app/Contents/MacOS/tunnelkeeper-gui"
"$repo/ci/identifier_freeze_check.sh" "$app"
# Updater settings come from the tracked plist (dmg-check.sh compares feed + key again at release);
# a test build carries its own feed + key and nothing else of its own.
for k in SUFeedURL SUPublicEDKey SUEnableAutomaticChecks SUAllowsAutomaticUpdates; do
  exp=$(plutil -extract "$k" raw -o - "$src_plist")
  if [ -n "$test_upd" ]; then
    case $k in SUFeedURL) exp=$TK_TEST_UPDATES_FEED ;; SUPublicEDKey) exp=$test_key ;; esac
  fi
  [ "$(plutil -extract "$k" raw -o - "$app/Contents/Info.plist" 2>/dev/null)" = "$exp" ] \
    || die "Info.plist $k is not $exp"
done

if [ -n "${TK_NOTARY_PROFILE:-}" ]; then
  zip=$out/notarize-app.zip
  ditto -c -k --keepParent "$app" "$zip"
  notarize "$zip" app
  rm -f "$zip"
  xcrun stapler staple "$app"
  xcrun stapler validate "$app"
fi

log "dmg (dmgbuild: window layout, background)"
dmgbuild_venv
rm -f "$dmg"
"$dmgbuild" -s "$repo/packaging/macos/dmg/settings.py" -D app="$app" \
  -D background="$repo/packaging/macos/dmg/background.tiff" Tunnelkeeper "$dmg" >&2
dmg_check "$dmg"
sign "$dmg"
codesign --verify --strict "$dmg"

if [ -n "${TK_NOTARY_PROFILE:-}" ]; then
  notarize "$dmg" dmg
  xcrun stapler staple "$dmg"
  xcrun stapler validate "$dmg"
  spctl -a -vv -t exec "$app"
  spctl -a -vv -t open --context context:primary-signature "$dmg"
  echo "package: ok, notarized: $dmg$nfr"
else
  echo "package: ok, NOT notarized (TK_NOTARY_PROFILE unset): $dmg$nfr"
fi
