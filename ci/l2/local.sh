#!/usr/bin/env bash
# Local per-release L2 run for macOS 27 (SPEC §C.test): until GitHub ships macos-27.
#
#   ci/l2/local.sh [test filter]          in a throwaway Tart VM (default)
#   ci/l2/local.sh --host [test filter]   on this Mac: changes its routes and DNS, cuts its network
#                                         during the Full-tunnel and no-route tests; asks first
#   ci/l2/local.sh --bridged <iface> [test filter]
#                                         VM bridged to this Mac's <iface> (BSD name, e.g. en0):
#                                         on the Gateway host's LAN, so local_onlink runs (V52, T72)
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

host='' bridged=''
while :; do
  case "${1:-}" in
    --host) host=1; shift ;;
    --bridged) bridged=${2:?--bridged needs an interface}; shift 2 ;;
    *) break ;;
  esac
done
[ -z "$host" ] || [ -z "$bridged" ] || die "--host and --bridged exclude each other"
[ -z "$bridged" ] || [ -n "${TK_L2_REMOTE_SSH:-}" ] || die "--bridged needs the Gateway host (TK_L2_REMOTE_SSH, TK_L2_REMOTE)"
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
  [ -z "$bridged" ] || remote_env+=(TK_L2_ONLINK=1)
fi

if [ -n "$host" ]; then
  printf 'This changes the routes and DNS of %s and cuts its network during Full-tunnel and no-route tests. Type yes: ' "$(hostname)" >&2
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
run_o=()
[ -z "$bridged" ] || run_o=(--net-bridged="$bridged")
tart run --no-graphics ${run_o[@]+"${run_o[@]}"} "$vm" >/dev/null 2>&1 &
cleanup() {
  gw_down
  tart stop "$vm" >/dev/null 2>&1 || true
  [ "${TK_L2_KEEP:-}" = 1 ] || tart delete "$vm" >/dev/null 2>&1 || true
}
trap cleanup EXIT
# Bridged guest address: no Tart DHCP lease. tart's arp resolver needs this Mac's ARP table to hold
# the guest (traffic first; a sandboxed shell may see an empty table). Else the Gateway host, on the
# same LAN, sweeps its /24; a neighbour with the guest's MAC (wired) or this Mac's as that host sees
# it (Wi-Fi bridging rewrites the guest's; this Mac may hide its own) whose en0 has the guest's MAC
# is the guest.
# shellcheck disable=SC2029 # values expand here on purpose
bridged_ip() {
  local want self c
  tart ip "$vm" --resolver arp 2>/dev/null && return
  want=$(sed -n 's/.*"macAddress" *: *"\([^"]*\)".*/\1/p' "${TART_HOME:-$HOME/.tart}/vms/$vm/config.json")
  self=$(ipconfig getifaddr "$bridged" || true)
  for c in $(ssh "$TK_L2_REMOTE_SSH" "p=${TK_L2_REMOTE%.*}; for i in \$(seq 254); do ping -c1 -W1 \$p.\$i >/dev/null 2>&1 & done; wait
    ip neigh show | awk -v w=$want -v s=$self '{ a[NR] = \$1; m[NR] = tolower(\$5) } \$1 == s { o = m[NR] }
      END { for (i = 1; i <= NR; i++) if (m[i] == w || (o != \"\" && m[i] == o)) print a[i] }'"); do
    [ "$c" != "$self" ] || continue
    [ "$(sshpass -p admin ssh "${ssh_o[@]}" -o ConnectTimeout=5 "admin@$c" "ifconfig en0 | awk '/ether/ {print \$2}'" 2>/dev/null)" = "$want" ] \
      && { echo "$c"; return; }
  done
  return 1
}
ip=
for _ in $(seq 60); do
  if [ -n "$bridged" ]; then ip=$(bridged_ip) || ip=; else ip=$(tart ip "$vm" 2>/dev/null) || ip=; fi
  [ -n "$ip" ] && sshpass -p admin ssh "${ssh_o[@]}" -o ConnectTimeout=5 "admin@$ip" true 2>/dev/null && break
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
# A command on the guest; ssh's own failure (255: login refused, as just after boot) is retried, the
# command's exit status never.
guest() {
  local rc=0 _
  for _ in 1 2 3 4 5 6; do
    if sshpass -p admin ssh "${ssh_o[@]}" "admin@$ip" "$@"; then return 0; else rc=$?; fi
    [ "$rc" = 255 ] || return "$rc"
    sleep 5
  done
  return "$rc"
}
guest 'cd ~/kit && ./run.sh sign'
[ ${#remote_env[@]} = 0 ] || remote_env+=("TK_L2_AS_OVPN=\$HOME/kit/as.ovpn")
# shellcheck disable=SC2029
guest "cd ~/kit && echo admin | sudo -S env ${remote_env[*]} ./run.sh test $*"
