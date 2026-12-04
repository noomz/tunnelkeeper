#!/usr/bin/env bash
# Tests ci/identifier_freeze_check.sh (V29): a fake bundle with the frozen ids passes; each changed id
# (Info.plist, Daemon plist, CLI / Engine signing id, a source constant) fails. Ad-hoc signing only: the
# check reads identifiers, codesign --verify is packaging/macos/build.sh's job. macOS only.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
check=$here/identifier_freeze_check.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0

expect() { # <ok|fail> <name> <args...>
  local want=$1 name=$2; shift 2
  if "$check" "$@" >"$tmp/out" 2>&1; then got=ok; else got=fail; fi
  if [ "$got" = "$want" ]; then echo "ok   $name"; else
    echo "FAIL $name: want $want, got $got"; sed 's/^/     /' "$tmp/out"; fails=1
  fi
}

# Copy of the files the check reads, so source mutations never touch the repo.
src() {
  rm -rf "$tmp/root"
  for f in crates/tunnelkeeper-gui/tauri.conf.json crates/tunnelkeeper-gui/macos/space.noomz.tunnelkeeper.daemon.plist \
           crates/tunnelkeeper/src/cli/uninstall.rs crates/tunnelkeeper-gui/src/lifecycle.rs \
           crates/tunnelkeeper-gui/src/probe.rs crates/tunnelkeeper-daemon/src/launcher.rs \
           crates/tunnelkeeper-keychain/src/store.rs packaging/macos/build.sh; do
    mkdir -p "$tmp/root/$(dirname "$f")"; cp "$repo/$f" "$tmp/root/$f"
  done
}

# <app> [engine-id-override] [cli-id]: fake bundle, ad-hoc signed inside-out.
bundle() {
  local a=$1 bad_engine=${2:-} cli=${3:-space.noomz.tunnelkeeper.cli} n id
  rm -rf "$a"
  mkdir -p "$a/Contents/MacOS" "$a/Contents/Helpers" "$a/Contents/Library/LaunchDaemons"
  cat > "$a/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>space.noomz.tunnelkeeper</string>
<key>CFBundleExecutable</key><string>tunnelkeeper-gui</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
EOF
  cp "$repo/crates/tunnelkeeper-gui/macos/space.noomz.tunnelkeeper.daemon.plist" "$a/Contents/Library/LaunchDaemons/"
  for n in tunnelkeeper-gui tunnelkeeper; do cp /usr/bin/true "$a/Contents/MacOS/$n"; done
  for n in openvpn openconnect charon; do
    cp /usr/bin/true "$a/Contents/Helpers/$n"
    id=space.noomz.tunnelkeeper.engine.$n
    [ "$n" = "$bad_engine" ] && id=space.noomz.tunnelkeeper.engine.other
    codesign -f -s - -i "$id" "$a/Contents/Helpers/$n" 2>/dev/null
  done
  codesign -f -s - -i "$cli" "$a/Contents/MacOS/tunnelkeeper" 2>/dev/null
  codesign -f -s - "$a" 2>/dev/null
}

app=$tmp/Tunnelkeeper.app
src
expect ok "sources" --root "$tmp/root"
bundle "$app"
expect ok "bundle" --root "$tmp/root" "$app"

/usr/libexec/PlistBuddy -c 'Set :CFBundleIdentifier space.noomz.other' "$app/Contents/Info.plist"
expect fail "Info.plist bundle id changed" --root "$tmp/root" "$app"

bundle "$app"
/usr/libexec/PlistBuddy -c 'Set :Label space.noomz.tunnelkeeper.other' \
  "$app/Contents/Library/LaunchDaemons/space.noomz.tunnelkeeper.daemon.plist"
expect fail "bundle Daemon Label changed" --root "$tmp/root" "$app"

bundle "$app"
mv "$app/Contents/Library/LaunchDaemons/space.noomz.tunnelkeeper.daemon.plist" \
  "$app/Contents/Library/LaunchDaemons/space.noomz.tunnelkeeper.other.plist"
expect fail "bundle Daemon plist renamed" --root "$tmp/root" "$app"

bundle "$app" charon
expect fail "Engine signing id changed" --root "$tmp/root" "$app"

bundle "$app" "" space.noomz.tunnelkeeper
expect fail "CLI signing id changed" --root "$tmp/root" "$app"

bundle "$app"
sed -i '' 's/"identifier": "space.noomz.tunnelkeeper"/"identifier": "space.noomz.tk"/' \
  "$tmp/root/crates/tunnelkeeper-gui/tauri.conf.json"
expect fail "tauri.conf.json identifier changed" --root "$tmp/root" "$app"

src
sed -i '' 's/space\.noomz\.tunnelkeeper\.engine\./space.noomz.tunnelkeeper.helper./' \
  "$tmp/root/crates/tunnelkeeper-daemon/src/launcher.rs"
expect fail "launcher Engine id prefix changed" --root "$tmp/root"

src
sed -i '' 's/space\.noomz\.tunnelkeeper\.{profile}/space.noomz.tk.{profile}/' \
  "$tmp/root/crates/tunnelkeeper-keychain/src/store.rs"
expect fail "keychain service changed" --root "$tmp/root"

src
sed -i '' 's/space\.noomz\.tunnelkeeper\.daemon\.plist/space.noomz.tk.daemon.plist/' \
  "$tmp/root/crates/tunnelkeeper/src/cli/uninstall.rs"
expect fail "CLI uninstall plist name changed" --root "$tmp/root"

src
sed -i '' 's/-i space\.noomz\.tunnelkeeper\.cli /-i space.noomz.tunnelkeeper /' "$tmp/root/packaging/macos/build.sh"
expect fail "build.sh CLI signing id changed" --root "$tmp/root"

[ "$fails" -eq 0 ] && echo "identifier_freeze_check_test: ok"
exit "$fails"
