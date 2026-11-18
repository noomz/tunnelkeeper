#!/usr/bin/env bash
# T4 spike: SMAppService daemon + mainApp driven from Rust (objc2) inside a Tauri bundle (I.os).
# Run as the logged-in admin user, not root: SMAppService registers from the user session.
# Needs TK_SIGN_IDENTITY (Developer ID Application identity name or hash; never committed, §C.lic).
# The Daemon approval in System Settings → Login Items is manual; the probe opens the pane and waits.
# Leaves Tunnelkeeper.app in /Applications; unregisters both services before exit.
set -euo pipefail

: "${TK_SIGN_IDENTITY:?set TK_SIGN_IDENTITY to a Developer ID Application identity}"
root=$(cd "$(dirname "$0")/.." && pwd)
label=space.noomz.tunnelkeeper.daemon
dest=/Applications/Tunnelkeeper.app
approval_wait_s=${TK_APPROVAL_WAIT_S:-300}

fail() { echo "macos_smappservice_probe: FAIL. $*" >&2; exit 1; }
step() { echo "== $*"; }
# Launch through LaunchServices so the app, not this shell, is the responsible process.
probe() {
  local out; out=$(mktemp)
  open -W -n --stdout "$out" --stderr "$out" "$dest" --args probe "$@" 2>/dev/null
  # open -W cannot block when the probe exits first; wait for its output instead.
  for _ in $(seq 50); do [ -s "$out" ] && break; sleep 0.2; done
  sleep 0.2
  cat "$out"
  ! grep -q ': error' "$out"
}
daemon_status() { probe status | sed -n 's/^daemon: //p'; }
app_status() { probe status | sed -n 's/^app: //p'; }

step "build"
# Compile with plain cargo, then let Tauri only bundle. `tauri build` exports MACOSX_DEPLOYMENT_TARGET,
# and with Xcode 27.2 (ld-27106.1) any value >= 15.0 makes proc-macro dylibs fail to load
# ("mis-aligned LINKEDIT string pool"). Packaging (T34) owns the real deployment-target fix.
unset MACOSX_DEPLOYMENT_TARGET
cargo build --release --locked --manifest-path "$root/Cargo.toml" -p tunnelkeeper
cargo build --release --locked --manifest-path "$root/Cargo.toml" -p tunnelkeeper-gui --features tauri/custom-protocol
(cd "$root/crates/tunnelkeeper-gui" && cargo tauri bundle --bundles app --no-sign)
built="$root/target/release/bundle/macos/Tunnelkeeper.app"

step "layout"
for f in Contents/MacOS/tunnelkeeper-gui Contents/MacOS/tunnelkeeper \
         "Contents/Library/LaunchDaemons/$label.plist"; do
  [ -e "$built/$f" ] || fail "missing $f"
done
plutil -lint "$built/Contents/Library/LaunchDaemons/$label.plist" >/dev/null
[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$built/Contents/Info.plist")" = space.noomz.tunnelkeeper ] \
  || fail "bundle id"
[ "$(/usr/libexec/PlistBuddy -c 'Print :LSUIElement' "$built/Contents/Info.plist")" = true ] || fail "LSUIElement"

step "sign inside-out (no --deep)"
codesign -f -s "$TK_SIGN_IDENTITY" -i space.noomz.tunnelkeeper.cli --options runtime --timestamp \
  "$built/Contents/MacOS/tunnelkeeper"
codesign -f -s "$TK_SIGN_IDENTITY" --options runtime --timestamp "$built"
codesign --verify --strict "$built"
cli_id=$(codesign -dv "$built/Contents/MacOS/tunnelkeeper" 2>&1 | sed -n 's/^Identifier=//p')
app_id=$(codesign -dv "$built" 2>&1 | sed -n 's/^Identifier=//p')
cli_team=$(codesign -dv "$built/Contents/MacOS/tunnelkeeper" 2>&1 | sed -n 's/^TeamIdentifier=//p')
app_team=$(codesign -dv "$built" 2>&1 | sed -n 's/^TeamIdentifier=//p')
[ "$cli_id" = space.noomz.tunnelkeeper.cli ] || fail "cli signing id $cli_id"
[ "$app_id" = space.noomz.tunnelkeeper ] || fail "app signing id $app_id"
[ -n "$cli_team" ] && [ "$cli_team" = "$app_team" ] || fail "team ids differ or missing"
echo "signed: app=$app_id cli=$cli_id (same team)"

step "install to /Applications"
if [ -d "$dest" ]; then
  probe unregister daemon || true
  probe unregister app || true
fi
rm -rf "$dest"
ditto "$built" "$dest"

step "register daemon"
# A never-registered daemon reports NotFound, not NotRegistered.
case "$(daemon_status)" in NotRegistered|NotFound) ;; *) fail "daemon not clean before register: $(daemon_status)";; esac
probe register daemon || fail "daemon register"
st=$(daemon_status)
echo "daemon status after register: $st"
if [ "$st" = RequiresApproval ]; then
  echo ">> Approve 'Tunnelkeeper' in System Settings → General → Login Items & Extensions (waiting ${approval_wait_s}s)"
  probe open-settings
  for _ in $(seq "$approval_wait_s"); do
    st=$(daemon_status); [ "$st" = Enabled ] && break; sleep 1
  done
fi
[ "$st" = Enabled ] || fail "daemon status $st after approval wait"

step "launchd runs the bundled CLI as root"
pid=""
for _ in $(seq 20); do
  pid=$(launchctl print "system/$label" 2>/dev/null | awk '$1=="pid"{print $3; exit}')
  [ -n "$pid" ] && break; sleep 1
done
[ -n "$pid" ] || { launchctl print "system/$label" || true; fail "no pid for system/$label"; }
lp=$(launchctl print "system/$label")
echo "$lp" | grep -E '^\s*(program identifier|parent bundle identifier|state|pid|runs|last exit code) ='
# BundleProgram: launchd resolves the path against the parent bundle, so it shows no absolute program path.
echo "$lp" | grep -qE '^\s*program identifier = Contents/MacOS/tunnelkeeper ' || fail "program not the bundled CLI"
echo "$lp" | grep -qE '^\s*parent bundle identifier = space\.noomz\.tunnelkeeper$' || fail "parent bundle id"
[ "$(ps -o uid= -p "$pid" | tr -d ' ')" = 0 ] || fail "daemon pid $pid not uid 0"
[ "$(ps -o command= -p "$pid")" = "tunnelkeeper daemon run" ] || fail "argv $(ps -o command= -p "$pid")"
sleep 3
pid2=$(launchctl print "system/$label" | awk '$1=="pid"{print $3; exit}')
[ "$pid" = "$pid2" ] || fail "daemon respawned ($pid -> $pid2)"
echo "daemon: pid $pid uid 0, stable"

step "register main app as login item"
probe register app || fail "app register"
[ "$(app_status)" = Enabled ] || fail "app status $(app_status)"

step "unregister both"
probe unregister daemon || fail "daemon unregister"
probe unregister app || fail "app unregister"
for _ in $(seq 20); do
  launchctl print "system/$label" >/dev/null 2>&1 || break; sleep 1
done
launchctl print "system/$label" >/dev/null 2>&1 && fail "system/$label still loaded"
[ "$(daemon_status)" = NotRegistered ] || fail "daemon status $(daemon_status) after unregister"
[ "$(app_status)" = NotRegistered ] || fail "app status $(app_status) after unregister"
if sudo -n true 2>/dev/null; then
  sudo sfltool dumpbtm | grep -n 'space.noomz.tunnelkeeper' || echo "btm: no tunnelkeeper entries"
else
  echo "btm: skipped (run: sudo sfltool dumpbtm | grep space.noomz.tunnelkeeper)"
fi

echo "macos_smappservice_probe: ok (app left at $dest)"
