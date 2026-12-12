#!/usr/bin/env bash
# Checks the release dmg that was built and notarized off CI (packaging/macos/build.sh with
# TK_NOTARY_PROFILE) before the release workflow's finalize job publishes it (SPEC §C.pkg, T36). macOS.
#
#   TK_TEAM_ID=<team id> packaging/release/dmg-check.sh <version> <Tunnelkeeper-<version>-arm64.dmg>
#
# Env: TK_TEAM_ID  required: the Developer ID team every signature must carry. The repo never holds it
#                  (§C.lic): CI passes the repository variable, a local run passes it by hand.
# Checks: name = version; stapled ticket; Gatekeeper accepts the dmg; mounted read-only, the app verifies
# (strict, deep) with every binary signed by TK_TEAM_ID, Sparkle included and its XPC services absent
# (T62); identifier_freeze_check (V29); binary_link_check on the binaries build.sh checks (V8); app
# CFBundleShortVersionString = version; SUFeedURL + SUPublicEDKey = this checkout's
# crates/tunnelkeeper-gui/macos/Info.plist (a test-key or test-feed build never passes).
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
die() { printf 'dmg-check: FAIL. %s\n' "$*" >&2; exit 1; }

v=${1:-}
dmg=${2:-}
[ -n "$v" ] && [ -n "$dmg" ] || die "usage: TK_TEAM_ID=<team id> $0 <version> <dmg>"
[ -n "${TK_TEAM_ID:-}" ] || die "TK_TEAM_ID is not set (CI: repository variable TK_TEAM_ID)"
[ "$(uname -s)" = Darwin ] || die "needs macOS"
[ "$(basename "$dmg")" = "Tunnelkeeper-$v-arm64.dmg" ] || die "$(basename "$dmg") is not Tunnelkeeper-$v-arm64.dmg"
[ -f "$dmg" ] || die "no file $dmg"

team() { codesign -dv "$1" 2>&1 | sed -n 's/^TeamIdentifier=//p'; }

xcrun stapler validate "$dmg" >&2 || die "$dmg: no valid stapled notarization ticket"
# spctl exits 0 when assessments are disabled ("override=security disabled"): require the verdict itself.
gk=$(spctl -a -vv -t open --context context:primary-signature "$dmg" 2>&1) || die "$dmg: Gatekeeper rejects it: $gk"
case $gk in *override=*) die "$dmg: Gatekeeper assessment overridden on this host: $gk" ;; esac
case $gk in *"source=Notarized Developer ID"*) ;; *) die "$dmg: not accepted as Notarized Developer ID: $gk" ;; esac
codesign --verify --strict "$dmg" || die "$dmg: signature does not verify"
[ "$(team "$dmg")" = "$TK_TEAM_ID" ] || die "$dmg: not signed by team TK_TEAM_ID"

mnt=$(mktemp -d)
mounted=
cleanup() {
  if [ -n "$mounted" ]; then hdiutil detach -quiet "$mnt" || hdiutil detach -quiet -force "$mnt" || true; fi
  rm -rf "$mnt"
}
trap cleanup EXIT
hdiutil attach -quiet -nobrowse -readonly -noautoopen -mountpoint "$mnt" "$dmg" || die "cannot mount $dmg"
mounted=1
app=$mnt/Tunnelkeeper.app
[ -d "$app" ] || die "$dmg holds no Tunnelkeeper.app"
codesign --verify --strict --deep --verbose=2 "$app" >&2 || die "Tunnelkeeper.app: signature does not verify"
xcrun stapler validate "$app" >&2 || die "Tunnelkeeper.app: no stapled ticket"
fw=$app/Contents/Frameworks/Sparkle.framework
for f in "$app" "$app"/Contents/MacOS/* "$app"/Contents/Helpers/* "$fw" "$fw/Versions/B/Autoupdate" \
  "$fw/Versions/B/Updater.app"; do
  [ "$(team "$f")" = "$TK_TEAM_ID" ] || die "${f#"$mnt"/}: not signed by team TK_TEAM_ID"
done
[ -z "$(find "$fw" -name '*.xpc' -o -name XPCServices)" ] || die "Sparkle XPC services in the bundle (app is not sandboxed)"
src_plist=$repo/crates/tunnelkeeper-gui/macos/Info.plist
for k in SUFeedURL SUPublicEDKey; do
  got=$(plutil -extract "$k" raw -o - "$app/Contents/Info.plist" 2>/dev/null || echo "<missing>")
  [ "$got" = "$(plutil -extract "$k" raw -o - "$src_plist")" ] || die "Tunnelkeeper.app $k is $got, not the one in $src_plist"
done
"$repo/ci/identifier_freeze_check.sh" "$app" >&2 || die "identifier_freeze_check (V29)"
"$repo/ci/binary_link_check.sh" "$app/Contents/MacOS/tunnelkeeper" "$app/Contents/MacOS/tunnelkeeper-gui" >&2 \
  || die "binary_link_check (V8)"
got=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app/Contents/Info.plist")
[ "$got" = "$v" ] || die "Tunnelkeeper.app version is $got, not $v"
echo "dmg-check: ok: $(basename "$dmg") (stapled, Gatekeeper accepted, signed by TK_TEAM_ID, ids frozen, links system only, version $v, production feed + key)"
