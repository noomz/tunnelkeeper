#!/usr/bin/env bash
# T5 spike (Linux): the desktop hands `globalprotectcallback:` URLs to tunnelkeeper-gui (I.os, §C.gui GP SAML).
# Checks: the .deb desktop entry (packaging/linux/tunnelkeeper-gui.desktop) carries MimeType x-scheme-handler/globalprotectcallback and Exec %u,
# xdg-mime resolves the scheme to it, xdg-open cold-launches the GUI and delivers the URL, a second URL
# reaches the running GUI via single-instance (second process exits), a real-looking callback is
# recorded by length only.
#   ci/linux_deeplink_probe.sh [tunnelkeeper-gui_<v>_<arch>.deb]
# The desktop entry comes from the GUI .deb built by packaging/linux/build.sh (default: the one
# tunnelkeeper-gui_*.deb in ${TK_OUT:-target/release/linux}); its Exec is pointed at a local release build.
# Run as the logged-in user inside the graphical session (WAYLAND_DISPLAY or DISPLAY, session D-Bus).
# Over SSH: eval "$(systemctl --user show-environment | sed -n 's/^\(WAYLAND_DISPLAY\|DISPLAY\|XDG_RUNTIME_DIR\|DBUS_SESSION_BUS_ADDRESS\|XDG_DATA_DIRS\|XDG_CURRENT_DESKTOP\)=/export &/p')"
# Installs the entry under ~/.local/share/applications for the run; restores the previous default after.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
scheme=globalprotectcallback
mime="x-scheme-handler/$scheme"
apps="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
entry=space.noomz.tunnelkeeper-deeplink-probe.desktop
log="${XDG_DATA_HOME:-$HOME/.local/share}/space.noomz.tunnelkeeper/logs/deeplink.log"
bin="$root/target/release/tunnelkeeper-gui"
prev_default=""

# Linux comm names stop at 15 chars ("tunnelkeeper-gu"), so match the built binary's command line.
gui_pids() { pgrep -u "$(id -u)" -f "^$bin( |$)" || true; }
quit_app() { pkill -u "$(id -u)" -f "^$bin( |$)" 2>/dev/null || true; for _ in $(seq 20); do [ -z "$(gui_pids)" ] && return 0; sleep 0.25; done; }
cleanup() {
  quit_app
  rm -f "$apps/$entry"
  update-desktop-database "$apps" 2>/dev/null || true
  if [ -n "$prev_default" ]; then xdg-mime default "$prev_default" "$mime"; fi
}
trap cleanup EXIT
fail() { echo "linux_deeplink_probe: FAIL. $*" >&2; exit 1; }
step() { echo "== $*"; }
wait_line() {
  for _ in $(seq 40); do grep -qxF "$1" "$log" 2>/dev/null && return 0; sleep 0.25; done
  echo "--- $log"; cat "$log" 2>/dev/null || true
  return 1
}
# xdg-open on a "generic" desktop (sway) runs the handler in the foreground and waits for it; the GUI
# never exits, so open in the background like a browser would.
open_url() { xdg-open "$1" >/dev/null 2>&1 & }
nonce() { od -An -tx1 -N8 /dev/urandom | tr -d ' \n'; }

[ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ] || fail "no graphical session (WAYLAND_DISPLAY/DISPLAY unset)"
[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ] || fail "no session D-Bus (single-instance hand-off needs it)"

if [ $# -ge 1 ]; then
  deb=$1
else
  debs=("${TK_OUT:-$root/target/release/linux}"/tunnelkeeper-gui_*.deb)
  [ "${#debs[@]}" = 1 ] && [ -f "${debs[0]}" ] || fail "want exactly one tunnelkeeper-gui_*.deb in ${TK_OUT:-$root/target/release/linux} (run packaging/linux/build.sh, or pass the .deb)"
  deb=${debs[0]}
fi
[ -f "$deb" ] || fail "no such .deb: $deb"
deb=$(cd "$(dirname "$deb")" && pwd)/$(basename "$deb")

step "build"
cargo build --release --locked --manifest-path "$root/Cargo.toml" -p tunnelkeeper-gui --features tauri/custom-protocol

step "desktop entry in $(basename "$deb")"
x=$(mktemp -d)
(cd "$x" && ar x "$deb" && tar -xf data.tar.*)
desk=$x/usr/share/applications/tunnelkeeper-gui.desktop
[ -f "$desk" ] || fail "$(basename "$deb") has no usr/share/applications/tunnelkeeper-gui.desktop"
cat "$desk"
grep -qE "^MimeType=(.*;)?$mime(;|$)" "$desk" || fail "MimeType lacks $mime"
grep -qE '^Exec=.* %[uU]$' "$desk" || fail "Exec has no %u: URL would not be passed"

step "install entry (Exec -> built binary) + set default"
prev_default=$(xdg-mime query default "$mime" || true)
echo "previous default: ${prev_default:-none}"
mkdir -p "$apps"
sed -E "s|^Exec=[^ ]+|Exec=$bin|" "$desk" >"$apps/$entry"
update-desktop-database "$apps"
xdg-mime default "$entry" "$mime"
[ "$(xdg-mime query default "$mime")" = "$entry" ] || fail "xdg-mime default is $(xdg-mime query default "$mime")"

quit_app
mkdir -p "$(dirname "$log")"
: >"$log"

step "cold launch by URL"
n1=$(nonce)
open_url "$scheme:tk-probe-$n1"
wait_line "probe $n1" || fail "cold-launch URL not delivered"
pid=$(gui_pids); [ -n "$pid" ] || fail "GUI not running after cold launch"
echo "delivered; GUI pid $pid"

step "URL to running GUI (single-instance hand-off)"
n2=$(nonce)
open_url "$scheme:tk-probe-$n2"
wait_line "probe $n2" || fail "warm URL not delivered"
sleep 1
[ "$(gui_pids)" = "$pid" ] || fail "second instance stayed: $(gui_pids | tr '\n' ' ')"
echo "delivered; still one instance ($pid)"

step "real-looking callback recorded by length only"
secret="PHByZWxvZ2luLWNvb2tpZT4$(nonce)PC9wcmVsb2dpbi1jb29raWU+"
open_url "$scheme:$secret"
wait_line "gp_callback len=${#secret}" || fail "callback not recorded"
grep -qF "$secret" "$log" && fail "callback payload written to $log"
echo "recorded: gp_callback len=${#secret}, payload absent"

echo "linux_deeplink_probe: ok"
