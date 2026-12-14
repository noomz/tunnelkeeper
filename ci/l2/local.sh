#!/usr/bin/env bash
# Local per-release L2 run for macOS 27 (SPEC §C.test): until GitHub ships macos-27.
#
#   ci/l2/local.sh [test filter]          in a throwaway Tart VM (default)
#   ci/l2/local.sh --host [test filter]   on this Mac: changes its routes and DNS, cuts its network
#                                         during the Full-tunnel tests; asks first
#
# The VM is cloned from TK_L2_IMAGE, booted headless, tested over SSH (the image's default admin
# login), and deleted at the end (TK_L2_KEEP=1 keeps it). Needs tart, sshpass; see ci/l2/run.sh.
#
# IPsec + openvpn-as (T44): with TK_L2_REMOTE_SSH (ssh target of a Linux Docker host the Mac under
# test reaches) and TK_L2_REMOTE (that host's address), the L1 strongSwan IKEv2 and Access Server
# fakes run there as containers (UDP 500 + 4500, AS on UDP 11194), and the local_* tests run
# against them. Without them run.sh skips local_*.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
image=${TK_L2_IMAGE:-ghcr.io/cirruslabs/macos-golden-gate-vanilla:27.2}
vm=tk-l2-local
die() { printf 'l2-local: %s\n' "$*" >&2; exit 1; }

host=
[ "${1:-}" = --host ] && { host=1; shift; }
"$repo/ci/l2/run.sh" prepare
kit=${TK_L2_KIT:-${CARGO_TARGET_DIR:-$repo/target}/l2-kit}

# Gateway host (T44). Credentials = the local_* tests' constants.
remote_env=()
gw_down() {
  [ -z "${TK_L2_REMOTE_SSH:-}" ] || ssh "$TK_L2_REMOTE_SSH" 'docker rm -f tk-l2-strongswan tk-l2-openvpn-as' >/dev/null 2>&1 || true
}
# Values expand here on purpose: the box gets them as literals.
# shellcheck disable=SC2029
gw_up() {
  local box=$TK_L2_REMOTE_SSH ip=$TK_L2_REMOTE f sacli=/usr/local/openvpn_as/scripts/sacli ovpn
  [[ $ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "TK_L2_REMOTE must be the Gateway host's IPv4 address"
  for f in strongswan openvpn-as; do
    tar cf - -C "$repo/ci/l1/fakes/$f" . | ssh "$box" "docker build -q -t tk-l1-$f -" >/dev/null \
      || die "docker build tk-l1-$f on $box failed"
  done
  gw_down
  ssh "$box" "docker run -d --name tk-l2-strongswan --cap-add NET_ADMIN -p 500:500/udp -p 4500:4500/udp \
    -e FAKE_PSK=l2-psk-Wd4nB6yQ -e FAKE_USER=alice -e FAKE_PASS=l2-secret-Ev2mK8rT tk-l1-strongswan" >/dev/null
  # No DNS: with internet, AS checks its free licence online and drops to 0 connections (seen
  # 2026-12-14); offline it keeps 2, as in L1 (no internet there).
  ssh "$box" "docker run -d --name tk-l2-openvpn-as --dns 127.0.0.1 --cap-add NET_ADMIN --device /dev/net/tun -p 11194:1194/udp \
    tk-l1-openvpn-as && docker exec tk-l2-openvpn-as touch /tk-l1-net-ready" >/dev/null
  as_on() {
    local _
    for _ in $(seq 120); do
      ssh "$box" "docker exec tk-l2-openvpn-as $sacli status 2>/dev/null" | grep -q '"openvpn_0": "on"' && return 0
      sleep 2
    done
    die "Access Server did not come up on $box"
  }
  ssh "$box" 'docker logs tk-l2-strongswan 2>&1' | grep -q 'L1 responder ready' \
    || { sleep 3; ssh "$box" 'docker logs tk-l2-strongswan 2>&1' | grep -q 'L1 responder ready'; } \
    || die "strongSwan responder not ready on $box"
  as_on
  ssh "$box" "docker exec tk-l2-openvpn-as sh -c '$sacli --key host.name --value $ip ConfigPut &&
    $sacli --user alice --key type --value user_connect UserPropPut &&
    $sacli --user alice --new_pass l2-secret-As9kPq2v SetLocalPassword && $sacli start'" >/dev/null
  as_on
  # The server's own user-login profile; its remotes name the container's ports: one UDP remote
  # through the published port instead.
  ovpn=$(ssh "$box" "docker exec tk-l2-openvpn-as $sacli --user alice GetUserlogin")
  grep -q '<ca>' <<<"$ovpn" || die "no user-login profile from the Access Server"
  { grep -v '^remote ' <<<"$ovpn"; echo "remote $ip 11194 udp"; } > "$kit/as.ovpn"
  remote_env=(TK_L2_REMOTE="$ip")
}
if [ -n "${TK_L2_REMOTE_SSH:-}" ]; then
  [ -n "${TK_L2_REMOTE:-}" ] || die "TK_L2_REMOTE_SSH needs TK_L2_REMOTE"
  trap gw_down EXIT
  gw_up
fi

if [ -n "$host" ]; then
  printf 'This changes the routes and DNS of %s and cuts its network during Full-tunnel tests. Type yes: ' "$(hostname)" >&2
  read -r answer
  [ "$answer" = yes ] || die "not confirmed"
  "$kit/run.sh" sign
  [ ${#remote_env[@]} = 0 ] || remote_env+=(TK_L2_AS_OVPN="$kit/as.ovpn")
  sudo env "${remote_env[@]}" "$kit/run.sh" test "$@"
  exit
fi

command -v tart >/dev/null || die "tart not found"
command -v sshpass >/dev/null || die "sshpass not found"
tart list 2>/dev/null | awk '{print $2}' | grep -qx "$vm" && die "a VM named $vm already exists: tart delete $vm"
ssh_o=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
  -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1)
tart clone "$image" "$vm"
tart run --no-graphics "$vm" >/dev/null 2>&1 &
cleanup() {
  gw_down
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
[ ${#remote_env[@]} = 0 ] || remote_env+=("TK_L2_AS_OVPN=\$HOME/kit/as.ovpn")
# shellcheck disable=SC2029
sshpass -p admin ssh "${ssh_o[@]}" "admin@$ip" "cd ~/kit && echo admin | sudo -S env ${remote_env[*]} ./run.sh test $*"
