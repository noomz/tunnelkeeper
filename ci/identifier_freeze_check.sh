#!/usr/bin/env bash
# V29: the frozen identifiers (SPEC §C.pkg, I.ids) are unchanged, in the sources and, given a built
# Tunnelkeeper.app, in its Info.plist, Daemon plist and code signatures. Changing one after the first
# signed release breaks launchd approval, keychain ACLs and the Engine check (V12): fix the change,
# never this list.
#
# Usage: ci/identifier_freeze_check.sh [--root <repo>] [<Tunnelkeeper.app>]   (macOS: plutil, codesign)
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
if [ "${1:-}" = --root ]; then root=$2; shift 2; fi
app=${1:-}

APP_ID=space.noomz.tunnelkeeper
CLI_ID=space.noomz.tunnelkeeper.cli
LABEL=space.noomz.tunnelkeeper.daemon
PLIST=$LABEL.plist
ENGINE_PREFIX=space.noomz.tunnelkeeper.engine.
ENGINES=(openvpn openconnect charon)
KEYCHAIN_SERVICE='format!("space.noomz.tunnelkeeper.{profile}")'

fail=0
bad() { echo "identifier_freeze_check: FAIL. $*" >&2; fail=1; }
eq() { [ "$2" = "$3" ] || bad "$1 = '$2', frozen '$3'"; }
has() { # <file> <fixed string> <what>
  grep -qF -- "$2" "$root/$1" 2>/dev/null || bad "$1: $3 no longer '$2'"
}
plist_get() { plutil -extract "$2" raw -o - "$1" 2>/dev/null || echo "<missing>"; }
daemon_plist() { # <file> <where>
  [ -f "$1" ] || { bad "$2: no $PLIST"; return; }
  eq "$2 Label" "$(plist_get "$1" Label)" "$LABEL"
  eq "$2 BundleProgram" "$(plist_get "$1" BundleProgram)" Contents/MacOS/tunnelkeeper
  eq "$2 AssociatedBundleIdentifiers" "$(plist_get "$1" AssociatedBundleIdentifiers.0)" "$APP_ID"
}
sig_id() { codesign -dv "$1" 2>&1 | sed -n 's/^Identifier=//p'; }

# Sources.
conf=crates/tunnelkeeper-gui/tauri.conf.json
eq "$conf identifier" "$(plist_get "$root/$conf" identifier)" "$APP_ID"
has "$conf" "\"Library/LaunchDaemons/$PLIST\": \"macos/$PLIST\"" "bundle file"
daemon_plist "$root/crates/tunnelkeeper-gui/macos/$PLIST" "crates/tunnelkeeper-gui/macos"
for f in crates/tunnelkeeper/src/cli/uninstall.rs crates/tunnelkeeper-gui/src/lifecycle.rs \
         crates/tunnelkeeper-gui/src/probe.rs; do
  has "$f" "\"$PLIST\"" "Daemon plist name"
done
has crates/tunnelkeeper-daemon/src/launcher.rs "format!(\"$ENGINE_PREFIX{}\"" "Engine signing id"
has crates/tunnelkeeper-keychain/src/store.rs "$KEYCHAIN_SERVICE" "keychain service"
has packaging/macos/build.sh "-i $CLI_ID " "CLI signing id"
has packaging/macos/build.sh "-i \"$ENGINE_PREFIX\$n\"" "Engine signing id"

# Built bundle.
if [ -n "$app" ]; then
  [ -d "$app" ] || { bad "no bundle $app"; exit 1; }
  eq "Info.plist CFBundleIdentifier" "$(plist_get "$app/Contents/Info.plist" CFBundleIdentifier)" "$APP_ID"
  daemon_plist "$app/Contents/Library/LaunchDaemons/$PLIST" "bundle"
  eq "app signing id" "$(sig_id "$app")" "$APP_ID"
  eq "CLI signing id" "$(sig_id "$app/Contents/MacOS/tunnelkeeper")" "$CLI_ID"
  for n in "${ENGINES[@]}"; do
    eq "$n signing id" "$(sig_id "$app/Contents/Helpers/$n")" "$ENGINE_PREFIX$n"
  done
fi

[ "$fail" -eq 0 ] && echo "identifier_freeze_check: ok${app:+ ($app)}"
exit "$fail"
