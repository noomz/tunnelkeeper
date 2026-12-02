#!/usr/bin/env bash
# Local per-release L2 run for macOS 27 (SPEC §C.test): until GitHub ships macos-27.
#
#   ci/l2/local.sh [test filter]          in a throwaway Tart VM (default)
#   ci/l2/local.sh --host [test filter]   on this Mac: changes its routes and DNS, cuts its network
#                                         during the Full-tunnel tests; asks first
#
# The VM is cloned from TK_L2_IMAGE, booted headless, tested over SSH (the image's default admin
# login), and deleted at the end (TK_L2_KEEP=1 keeps it). Needs tart, sshpass; see ci/l2/run.sh.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
image=${TK_L2_IMAGE:-ghcr.io/cirruslabs/macos-golden-gate-vanilla:27.2}
vm=tk-l2-local
die() { printf 'l2-local: %s\n' "$*" >&2; exit 1; }

host=
[ "${1:-}" = --host ] && { host=1; shift; }
"$repo/ci/l2/run.sh" prepare
kit=${TK_L2_KIT:-${CARGO_TARGET_DIR:-$repo/target}/l2-kit}

if [ -n "$host" ]; then
  printf 'This changes the routes and DNS of %s and cuts its network during Full-tunnel tests. Type yes: ' "$(hostname)" >&2
  read -r answer
  [ "$answer" = yes ] || die "not confirmed"
  "$kit/run.sh" sign
  exec sudo "$kit/run.sh" test "$@"
fi

command -v tart >/dev/null || die "tart not found"
command -v sshpass >/dev/null || die "sshpass not found"
tart list 2>/dev/null | awk '{print $2}' | grep -qx "$vm" && die "a VM named $vm already exists: tart delete $vm"
ssh_o=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
  -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1)
tart clone "$image" "$vm"
tart run --no-graphics "$vm" >/dev/null 2>&1 &
cleanup() {
  tart stop "$vm" >/dev/null 2>&1 || true
  [ "${TK_L2_KEEP:-}" = 1 ] || tart delete "$vm" >/dev/null 2>&1 || true
}
trap cleanup EXIT
ip=
for _ in $(seq 60); do
  ip=$(tart ip "$vm" 2>/dev/null) && [ -n "$ip" ] && sshpass -p admin ssh "${ssh_o[@]}" -o ConnectTimeout=5 "admin@$ip" true 2>/dev/null && break
  ip=
  sleep 3
done
[ -n "$ip" ] || die "VM did not come up"
# Just after boot the guest may still refuse a login it accepted a second ago.
pushed=
for _ in 1 2 3 4; do
  sleep 5
  if tar cf - -C "$(dirname "$kit")" "$(basename "$kit")" \
    | sshpass -p admin ssh "${ssh_o[@]}" "admin@$ip" 'rm -rf ~/kit && mkdir -p ~/kit && tar xf - -C ~/kit --strip-components 1'; then
    pushed=1
    break
  fi
done
[ -n "$pushed" ] || die "could not copy the kit to the VM"
sshpass -p admin ssh "${ssh_o[@]}" "admin@$ip" 'cd ~/kit && ./run.sh sign'
# shellcheck disable=SC2029
sshpass -p admin ssh "${ssh_o[@]}" "admin@$ip" "cd ~/kit && echo admin | sudo -S ./run.sh test $*"
