#!/usr/bin/env bash
# T5 spike (macOS): the OS hands `globalprotectcallback:` URLs to Tunnelkeeper.app (I.os, §C.gui GP SAML).
# Checks: CFBundleURLTypes in the bundle, LaunchServices resolves the scheme to /Applications/Tunnelkeeper.app,
# a URL cold-launches the app and is delivered, a second URL reaches the running app (no second instance),
# a real-looking callback is recorded by length only.
# Run as the logged-in user. TK_SIGN_IDENTITY optional (default ad-hoc "-"; never committed, §C.lic).
# Leaves Tunnelkeeper.app in /Applications, quits it before exit.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
ident=${TK_SIGN_IDENTITY:--}
dest=/Applications/Tunnelkeeper.app
log="$HOME/Library/Logs/space.noomz.tunnelkeeper/deeplink.log"
lsregister=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
scheme=globalprotectcallback

fail() { echo "macos_deeplink_probe: FAIL. $*" >&2; quit_app; exit 1; }
step() { echo "== $*"; }
quit_app() { pkill -x tunnelkeeper-gui 2>/dev/null || true; for _ in $(seq 20); do pgrep -x tunnelkeeper-gui >/dev/null || return 0; sleep 0.25; done; }
handler() {
  osascript -l JavaScript -e "ObjC.import('AppKit'); const u = \$.NSWorkspace.sharedWorkspace.URLForApplicationToOpenURL(\$.NSURL.URLWithString('$scheme:x')); u.isNil() ? 'none' : u.path.js"
}
wait_line() {
  for _ in $(seq 40); do grep -qxF "$1" "$log" 2>/dev/null && return 0; sleep 0.25; done
  echo "--- $log"; cat "$log" 2>/dev/null || true
  return 1
}
nonce() { od -An -tx1 -N8 /dev/urandom | tr -d ' \n'; }

step "build"
# Plain cargo, then Tauri bundles only (B1: tauri build exports MACOSX_DEPLOYMENT_TARGET).
unset MACOSX_DEPLOYMENT_TARGET
cargo build --release --locked --manifest-path "$root/Cargo.toml" -p tunnelkeeper
cargo build --release --locked --manifest-path "$root/Cargo.toml" -p tunnelkeeper-gui --features tauri/custom-protocol
(cd "$root/crates/tunnelkeeper-gui" && cargo tauri bundle --bundles app --no-sign)
built="$root/target/release/bundle/macos/Tunnelkeeper.app"

step "Info.plist declares the scheme"
got=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleURLTypes:0:CFBundleURLSchemes:0' "$built/Contents/Info.plist" 2>/dev/null || true)
[ "$got" = "$scheme" ] || fail "CFBundleURLTypes scheme '$got'"
/usr/libexec/PlistBuddy -c 'Print :CFBundleURLTypes' "$built/Contents/Info.plist"

step "sign (identity: $([ "$ident" = - ] && echo ad-hoc || echo set)) + install"
codesign -f -s "$ident" -i space.noomz.tunnelkeeper.cli --options runtime --timestamp=none "$built/Contents/MacOS/tunnelkeeper"
codesign -f -s "$ident" --options runtime --timestamp=none "$built"
codesign --verify --strict "$built"
quit_app
rm -rf "$dest"
ditto "$built" "$dest"
# Only the installed copy may own the scheme; the build output would otherwise compete.
"$lsregister" -u "$built" 2>/dev/null || true
"$lsregister" -f "$dest"

step "LaunchServices handler"
h=$(handler)
echo "handler: $h"
[ "$h" = "$dest" ] || fail "scheme resolves to '$h', not $dest"

mkdir -p "$(dirname "$log")"
: >"$log"

step "cold launch by URL"
n1=$(nonce)
open "$scheme:tk-probe-$n1"
wait_line "probe $n1" || fail "cold-launch URL not delivered"
pid=$(pgrep -x tunnelkeeper-gui) || fail "app not running after cold launch"
echo "delivered; app pid $pid"

step "URL to running app"
n2=$(nonce)
open "$scheme:tk-probe-$n2"
wait_line "probe $n2" || fail "warm URL not delivered"
[ "$(pgrep -x tunnelkeeper-gui)" = "$pid" ] || fail "second instance or restart: $(pgrep -x tunnelkeeper-gui | tr '\n' ' ')"
echo "delivered; still one instance ($pid)"

step "real-looking callback recorded by length only"
secret="PHByZWxvZ2luLWNvb2tpZT4$(nonce)PC9wcmVsb2dpbi1jb29raWU+"
open "$scheme:$secret"
wait_line "gp_callback len=${#secret}" || fail "callback not recorded"
grep -qF "$secret" "$log" && fail "callback payload written to $log"
echo "recorded: gp_callback len=${#secret}, payload absent"

quit_app
echo "macos_deeplink_probe: ok (app left at $dest)"
