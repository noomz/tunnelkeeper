#!/usr/bin/env bash
# T35 install test of the Linux .debs under real systemd (SPEC §C.pkg Linux, §C.arch Linux; B3, B9,
# B26, B33, V12, V38): what the packaged unit really allows (ProtectSystem=strict, capabilities,
# KillMode) and what the maintainer scripts really do. L1 runs the Daemon in a transient unit, not this.
#
#   sudo ci/linux_package_test.sh <dir holding tunnelkeeper_<v>_<arch>.deb + tunnelkeeper-gui_<v>_<arch>.deb>
#   sudo TK_PKG_MODE=pacman ci/linux_package_test.sh <dir holding the installed *.pkg.tar.zst>
#        (Arch: AUR packages installed + unit enabled by the caller)
#
# TK_PKG_MODE=pacman runs only the distro-neutral steps 2-8 against the installed tunnelkeeper-bin +
# tunnelkeeper-gui-bin (step 6 verifies with pacman -Qkk; step 7b 'pacman -U' the same packages again
# with a Tunnel up; step 8 removes with pacman -Rns), as ci/linux_package_vm.sh arch does after
# 'pacman -U' + 'systemctl enable --now'. It runs only when TK_PKG_THROWAWAY=1 (exported by
# ci/linux_package_vm.sh) and the marker below exists (the VM writes it before 'pacman -U').
#
# Root on Ubuntu 24.04 or Debian 13, systemd as PID 1, systemd-resolved running (OrbStack machines mask it: once,
# 'systemctl unmask systemd-resolved && systemctl enable --now systemd-resolved'; and their LXC drop-in
# /run/systemd/system/service.d/zzz-lxc-service.conf turns every unit's sandbox off: mask it once with
# 'mkdir -p /etc/systemd/system/service.d && ln -s /dev/null /etc/systemd/system/service.d/zzz-lxc-service.conf
# && systemctl daemon-reload'). Throwaway hosts only
# (CI runner, fresh VM / OrbStack machine): it installs, removes and purges the packages and, for steps
# 5-9, routes the host's IPv4 default through a local fake Gateway. Refuses when tunnelkeeper is
# installed or /etc/tunnelkeeper exists, unless an earlier run of this script left them: marker
# /var/lib/tk-pkg-test/owner, written before it installs anything, lists the sha256 of the dpkg control
# files (md5sums, postrm, conffiles) of the .debs it installs, and every such file dpkg holds for an
# installed or config-files tunnelkeeper* package must be listed there (a package from elsewhere → refuse).
# Needs: docker, gnupg, dpkg-dev, xz-utils, desktop-file-utils, jq, iproute2, network (GUI deps from the
# distro archive, fake image ci/l1/fakes/openvpn): all fetched before any route changes.
#
# Lab (L1's, with the Daemon as the packaged unit in the host netns): the OpenVPN community fake runs
# with --network none, joined by veth tkpkg0 10.231.0.2/24 <-> gw0 10.231.0.1/24. For steps 5-9,
# 'default via 10.231.0.1 metric 10' makes tkpkg0 the Daemon's uplink (lowest metric, §C.arch), so the
# Gateway pin goes through the fake as in L1. Control channel: a Full Tunnel adds 0/1 + 128/1 + the
# IPv6 halves via tkN and sends all DNS to tkN. OrbStack's shell runs over ::1 (local table: not
# affected). An IPv4 ssh client ($SSH_CONNECTION) gets a /32 via the original default route; processes
# of $SUDO_UID (the CI runner user) get 'ip rule uidrange → table 4231' (original default route). Name
# lookups still fail while a Full Tunnel is up (the fake's pushed DNS server does not exist).
#
# TK_PKG_DNS picks the host DNS backend the Daemon must use (§C.arch Linux; default resolved):
#   resolved    systemd-resolved runs (per-link DNS, resolvectl).
#   resolvconf  no resolved (stopped + masked, or not installed), no NetworkManager; resolvconf
#               (Debian resolvconf or openresolv, not systemd's shim) → record tunnelkeeper-<tkN>.
#   file        none of the three (systemd's resolvconf shim may be there: resolved installed but masked):
#               the Daemon rewrites the plain /etc/resolv.conf in place, backup in /var/lib/tunnelkeeper.
# resolvconf and file add 5b (kill -9 of the Daemon with a Tunnel up: the next start reverts, V1); file
# adds 5c (host replaces /etc/resolv.conf by rename while a Tunnel is up: external edit keeping marker
# restores baseline; foreign replacement without marker is kept; both report and clean up state).
set -euo pipefail
umask 022
mode=${TK_PKG_MODE:-deb}
dns=${TK_PKG_DNS:-resolved}

repo=$(cd "$(dirname "$0")/.." && pwd)
unit=tunnelkeeper.service
sock=/run/tunnelkeeper/tunnelkeeper.sock
libexec=/usr/libexec/tunnelkeeper
marker_dir=/var/lib/tk-pkg-test
marker=$marker_dir/owner
list=/etc/apt/sources.list.d/tk-pkg-test.list
keyring=/etc/apt/keyrings/tk-pkg-test.gpg
fake=tk-pkg-fake
veth=tkpkg0
gw=10.231.0.1
client=10.231.0.2
ctl_table=4231
probe_user=tkpkg-probe
user_name=alice
pass=pkg-secret-Rk4mWq9z
caps_want="cap_chown cap_kill cap_net_admin cap_net_bind_service cap_net_raw cap_setgid cap_setuid"

die() { printf 'linux_package_test: %s\n' "$*" >&2; exit 2; }
log() { printf '== %s\n' "$*"; }
ok() { printf 'ok   %s\n' "$1"; }
cursor=
# Unit journal since $cursor (this run, or this phase).
jctl() { journalctl -u "$unit" --no-pager -o cat --after-cursor "$cursor" 2>/dev/null; }
new_cursor() { journalctl -n 0 --show-cursor 2>/dev/null | sed -n 's/^-- cursor: //p'; }
fail() { # <check> [context...]
  printf 'FAIL %s\n' "$1"
  shift
  [ $# -eq 0 ] || printf '%s\n' "$@"
  printf -- '--- journalctl -u %s (this run, last 60 lines)\n' "$unit"
  journalctl -u "$unit" --no-pager -o short-precise --after-cursor "$run_cursor" 2>/dev/null | tail -n 60 || true
  exit 1
}
check() { # <check> <cmd...>: cmd's output is the failure context
  local name=$1 out
  shift
  if out=$("$@" 2>&1); then ok "$name"; else fail "$name" "$out"; fi
}
eq() { [ "$1" = "$2" ] || { printf 'want: %s\ngot:  %s\n' "$2" "$1"; return 1; }; }
contains() { case $1 in *"$2"*) ;; *) printf 'no %s in:\n%s\n' "$2" "$1"; return 1 ;; esac; }
lacks() { case $1 in *"$2"*) printf '%s in:\n%s\n' "$2" "$1"; return 1 ;; esac; }
matches() { grep -qE -- "$2" <<<"$1" || { printf 'no line matching %s in:\n%s\n' "$2" "$1"; return 1; }; }
# wait_for <secs> <cmd...>: polls every 0.2 s until cmd succeeds.
wait_for() {
  local n=$(($1 * 5))
  shift
  while ! "$@" >/dev/null 2>&1; do
    n=$((n - 1))
    [ "$n" -gt 0 ] || return 1
    sleep 0.2
  done
}
# bounded <secs> <stdin file> <out file> <cmd...>: runs cmd, killed after secs (exit 124).
bounded() {
  local secs=$1 in=$2 out=$3 p n
  shift 3
  "$@" <"$in" >"$out" 2>&1 &
  p=$!
  n=$((secs * 5))
  while kill -0 "$p" 2>/dev/null; do
    n=$((n - 1))
    if [ "$n" -le 0 ]; then
      kill "$p" 2>/dev/null
      wait "$p" 2>/dev/null
      return 124
    fi
    sleep 0.2
  done
  wait "$p"
}

# --- preconditions ---------------------------------------------------------------------------------
[ "$(uname -s)" = Linux ] || die "needs Linux"
[ "$(id -u)" = 0 ] || die "needs root"
[ "$(cat /proc/1/comm)" = systemd ] && [ -d /run/systemd/system ] || die "needs systemd as PID 1"
# shellcheck disable=SC1091
. /etc/os-release
case $mode in
  deb)
    [ "$ID" = ubuntu ] && [ "$VERSION_ID" = 24.04 ] || { [ "$ID" = debian ] && [ "$VERSION_ID" = 13 ]; } \
      || die "needs Ubuntu 24.04 or Debian 13 (this is $PRETTY_NAME)"
    ;;
  pacman)
    [ "$ID" = arch ] || die "TK_PKG_MODE=pacman needs Arch Linux (this is $PRETTY_NAME)"
    [ "${TK_PKG_THROWAWAY:-}" = 1 ] && [ -f "$marker" ] \
      || die "TK_PKG_MODE=pacman runs only on a throwaway VM: TK_PKG_THROWAWAY=1 and $marker (ci/linux_package_vm.sh sets both)"
    pacman -Q tunnelkeeper-bin tunnelkeeper-gui-bin >/dev/null || die "install tunnelkeeper-bin + tunnelkeeper-gui-bin first"
    pkgs=()
    for p in tunnelkeeper-bin tunnelkeeper-gui-bin; do
      f=("${1:-}"/"$p"-[0-9]*.pkg.tar.zst)
      [ "${#f[@]}" = 1 ] && [ -f "${f[0]}" ] || die "usage: TK_PKG_MODE=pacman $0 <dir with exactly one $p-*.pkg.tar.zst>"
      pkgs+=("${f[0]}")
    done
    ;;
  *) die "unknown TK_PKG_MODE $mode (deb, pacman)" ;;
esac
case $dns in
  resolved) systemctl is-active -q systemd-resolved || die "needs a running systemd-resolved (see header)" ;;
  resolvconf | file)
    ! systemctl is-active -q systemd-resolved || die "TK_PKG_DNS=$dns: systemd-resolved runs (stop + mask it)"
    # resolvectl or any bus call could activate it again: masked, or not installed.
    if systemctl cat systemd-resolved.service >/dev/null 2>&1; then
      [ "$(systemctl is-enabled systemd-resolved 2>/dev/null || true)" = masked ] \
        || die "TK_PKG_DNS=$dns: mask systemd-resolved"
    fi
    ! systemctl is-active -q NetworkManager || die "TK_PKG_DNS=$dns: NetworkManager runs"
    rc_bin=
    for p in /usr/sbin/resolvconf /sbin/resolvconf /usr/bin/resolvconf; do # the Daemon's list (dns.rs)
      if [ -e "$p" ]; then rc_bin=$p; break; fi
    done
    if [ "$dns" = resolvconf ]; then
      [ -n "$rc_bin" ] || die "TK_PKG_DNS=resolvconf: no resolvconf"
      case $(readlink -f "$rc_bin") in
        */resolvectl) die "TK_PKG_DNS=resolvconf: $rc_bin is systemd's resolvconf shim" ;;
      esac
    else
      # systemd's resolvconf shim (a link to resolvectl) only talks to resolved: the Daemon skips it.
      case $(readlink -f "${rc_bin:-/nonexistent}") in
        /nonexistent | */resolvectl) ;;
        *) die "TK_PKG_DNS=file: $rc_bin exists (the Daemon would use resolvconf)" ;;
      esac
      [ -f /etc/resolv.conf ] && [ ! -L /etc/resolv.conf ] || die "TK_PKG_DNS=file: /etc/resolv.conf must be a plain file"
      ! grep -q 'Generated by NetworkManager' /etc/resolv.conf || die "TK_PKG_DNS=file: NetworkManager wrote /etc/resolv.conf"
    fi
    ;;
  *) die "unknown TK_PKG_DNS $dns (resolved, resolvconf, file)" ;;
esac
lxc=service.d/zzz-lxc-service.conf
[ ! -e "/run/systemd/system/$lxc" ] || [ "$(readlink "/etc/systemd/system/$lxc")" = /dev/null ] \
  || die "/run/systemd/system/$lxc switches every unit's sandbox off (LXC): mask it (see header)"
tools="docker desktop-file-validate jq ip nsenter findmnt runuser"
[ "$dns" != resolved ] || tools="$tools resolvectl"
[ "$mode" = pacman ] || tools="docker gpg gpgconf dpkg-scanpackages xz $tools"
for t in $tools; do
  command -v "$t" >/dev/null || die "missing $t"
done
if [ "$mode" = deb ]; then
dir=${1:-}
[ -d "$dir" ] || die "usage: $0 <dir with the .debs>"
arch=$(dpkg --print-architecture)
debs=()
for p in tunnelkeeper tunnelkeeper-gui; do
  f=("$dir"/"$p"_*_"$arch".deb)
  [ "${#f[@]}" = 1 ] && [ -f "${f[0]}" ] || die "want exactly one $dir/${p}_*_$arch.deb"
  debs+=("$(cd "$(dirname "${f[0]}")" && pwd)/$(basename "${f[0]}")")
done
version=$(dpkg-deb -f "${debs[0]}" Version)

pkg_status() { dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null | sed 's/^not-installed$//' || true; }
present() {
  [ -n "$(pkg_status tunnelkeeper)$(pkg_status tunnelkeeper-gui)" ] || [ -e /etc/tunnelkeeper ]
}
# "sha256 <hex>" of the dpkg control files the .debs install.
ctl_hashes() {
  local deb d f
  for deb in "$@"; do
    d=$(mktemp -d)
    dpkg-deb -e "$deb" "$d/c"
    for f in md5sums postrm conffiles; do
      [ ! -f "$d/c/$f" ] || echo "sha256 $(sha256sum <"$d/c/$f" | cut -d' ' -f1)"
    done
    rm -rf "$d"
  done
}
# Leftovers are ours: at least one dpkg control file of an installed or config-files tunnelkeeper*
# package, and each one listed in the marker.
ours() {
  local p f n=0
  for p in tunnelkeeper tunnelkeeper-gui; do
    [ -n "$(pkg_status "$p")" ] || continue
    for f in "/var/lib/dpkg/info/$p.md5sums" "/var/lib/dpkg/info/$p.postrm" "/var/lib/dpkg/info/$p.conffiles"; do
      [ -f "$f" ] || continue
      grep -qxF "sha256 $(sha256sum <"$f" | cut -d' ' -f1)" "$marker" || return 1
      n=$((n + 1))
    done
  done
  [ "$n" -gt 0 ]
}
if present; then
  [ -f "$marker" ] || die "tunnelkeeper is installed or /etc/tunnelkeeper exists, and this script did not put it there: refusing"
  ours || die "$marker exists (a killed run?), but the installed tunnelkeeper packages are not the ones it installed: refusing (purge by hand)"
  log "purging what an earlier run of this script left"
  apt-get purge -y -qq tunnelkeeper tunnelkeeper-gui >/dev/null 2>&1 || true
  rm -rf "$marker_dir"
fi
fi

work=$(mktemp -d /tmp/tk-pkg.XXXXXX)
chmod 0755 "$work" # _apt reads the file:// repo
export GNUPGHOME=$work/gnupg
apt_repo=$work/repo
apt_lists=$(printf %s "$apt_repo" | tr / _)
ctl_peer=
ctl_rule=
engine_bak=

cleanup() {
  local rc=$?
  set +e
  if [ -n "$engine_bak" ] && [ -f "$engine_bak" ]; then cp -a "$engine_bak" "$libexec/openvpn"; fi
  ip route del default via "$gw" dev "$veth" metric 10 2>/dev/null
  [ -z "$ctl_peer" ] || ip route del "$ctl_peer/32" 2>/dev/null
  if [ -n "$ctl_rule" ]; then
    # shellcheck disable=SC2086
    ip rule del $ctl_rule 2>/dev/null
    ip route flush table "$ctl_table" 2>/dev/null
  fi
  ip link del "$veth" 2>/dev/null
  docker rm -f "$fake" >/dev/null 2>&1
  id "$probe_user" >/dev/null 2>&1 && userdel "$probe_user"
  if [ -f "$marker" ]; then
    if [ "$mode" = deb ]; then
      apt-get purge -y -qq tunnelkeeper tunnelkeeper-gui >/dev/null 2>&1
    elif pacman -Q tunnelkeeper-bin >/dev/null 2>&1; then
      pacman -Rns --noconfirm tunnelkeeper-gui-bin tunnelkeeper-bin >/dev/null 2>&1
    fi
    rm -rf "$marker_dir"
  fi
  rm -f "$list" "$keyring" /var/lib/apt/lists/*"$apt_lists"_*
  gpgconf --kill all 2>/dev/null
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

run_cursor=$(new_cursor)
[ -n "$run_cursor" ] || die "no journal cursor"
cursor=$run_cursor
SECONDS=0

# --- lab: fake Gateway (network needed: image build) ------------------------------------------------
log "lab: fake Gateway"
docker build -q -t tk-l1-openvpn "$repo/ci/l1/fakes/openvpn" >/dev/null
docker rm -f "$fake" >/dev/null 2>&1 || true
docker run -d --name "$fake" --network none --cap-add NET_ADMIN --device /dev/net/tun \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 -e FAKE_USER="$user_name" -e FAKE_PASS="$pass" tk-l1-openvpn >/dev/null
fpid=$(docker inspect -f '{{.State.Pid}}' "$fake")
ip link del "$veth" 2>/dev/null || true
ip link add "$veth" type veth peer name gw0 netns "$fpid"
ip addr add "$client/24" dev "$veth"
ip link set "$veth" up
nsenter -t "$fpid" -n ip addr add "$gw/24" dev gw0
nsenter -t "$fpid" -n ip link set gw0 up
nsenter -t "$fpid" -n ip route add default dev gw0
fake_ready() { docker logs "$fake" 2>&1 | grep -q "Initialization Sequence Completed"; }
wait_for 30 fake_ready || fail "fake Gateway up" "$(docker logs "$fake" 2>&1 | tail -20)"
ca=$(docker exec "$fake" cat /fake/pki/ca.crt)
ovpn="client
dev tun
proto udp
remote $gw 1194
nobind
auth-user-pass
remote-cert-tls server
verify-x509-name server name
<ca>
$ca
</ca>"
{
  printf 'version = 1\nprotocol = "openvpn"\nroutes = ["0.0.0.0/0"]\n[openvpn]\n'
  printf "config = '''\n%s\n'''\n" "$ovpn"
} >"$work/ovpn.toml"
printf '%s\n' "$ovpn" >"$work/pkg-import.ovpn"
printf '%s\n%s\n' "$user_name" "$pass" >"$work/creds"
chmod 0600 "$work/creds"

# --- 1. signed local apt repo → apt-get install ------------------------------------------------------
if [ "$mode" = deb ]; then
log "1. install from a signed file:// apt repo"
mkdir -m 0700 "$GNUPGHOME"
gpg --batch --passphrase '' --quick-generate-key "tk-pkg-test <tk-pkg-test@example.invalid>" ed25519 sign never >/dev/null 2>&1
fpr=$(gpg --batch --with-colons --list-keys tk-pkg-test | awk -F: '$1=="fpr"{print $10; exit}')
# A copy: apt-repo.sh refuses any key but a committed packaging/linux/tunnelkeeper-archive-keyring.asc.
install -m 0755 "$repo/packaging/linux/apt-repo.sh" "$work/apt-repo.sh"
check "apt-repo.sh builds the repo" env TK_APT_KEY="$fpr" "$work/apt-repo.sh" "$apt_repo" "${debs[@]}"
chmod -R a+rX "$apt_repo"
install -d -m 0755 /etc/apt/keyrings "$marker_dir"
{ echo "linux_package_test $(date -u +%FT%TZ)"; ctl_hashes "${debs[@]}"; } >"$marker"
check "marker lists the control files of both .debs" test "$(grep -c '^sha256 ' "$marker")" -ge 4
install -m 0644 "$apt_repo/tunnelkeeper-archive-keyring.gpg" "$keyring"
printf 'deb [signed-by=%s] file://%s stable main\n' "$keyring" "$apt_repo" >"$list"
export DEBIAN_FRONTEND=noninteractive
check "apt-get update (signed repo)" apt-get update -q
check "candidate $version from the local repo" matches "$(apt-cache policy tunnelkeeper)" "file:$apt_repo stable/main"
check "apt-get install tunnelkeeper tunnelkeeper-gui" apt-get install -y -q tunnelkeeper tunnelkeeper-gui
check "both installed at $version" eq "$(dpkg-query -W -f='${Version} ' tunnelkeeper tunnelkeeper-gui)" "$version $version "
fi

# --- 2. files, modes, group, unit ---------------------------------------------------------------------
log "2. installed state"
mode() { stat -c '%U:%G %a' "$1"; }
grp=$(getent group tunnelkeeper || true)
gid=$(cut -d: -f3 <<<"$grp")
sys_gid_max=$(awk '$1 == "SYS_GID_MAX" { print $2 }' /etc/login.defs)
check "group tunnelkeeper exists" test -n "$grp"
check "group tunnelkeeper is a system group (gid $gid)" test "$gid" -le "${sys_gid_max:-999}"
check "group tunnelkeeper has no members" eq "$(cut -d: -f4 <<<"$grp")" ""
check "unit enabled" eq "$(systemctl is-enabled "$unit")" enabled
check "unit active" systemctl is-active -q "$unit"
check "socket appears" wait_for 10 test -S "$sock"
check "socket root:tunnelkeeper 0660" eq "$(mode "$sock")" "root:tunnelkeeper 660"
check "runtime dir root:tunnelkeeper 0750" eq "$(mode /run/tunnelkeeper)" "root:tunnelkeeper 750"
check "state dir root 0700" eq "$(mode /var/lib/tunnelkeeper)" "root:root 700"
check "NM conf.d installed" test -f /usr/lib/NetworkManager/conf.d/90-tunnelkeeper-unmanaged.conf
check "tmpfiles.d/tunnelkeeper.conf installed" test -f /usr/lib/tmpfiles.d/tunnelkeeper.conf
check "/run/resolvconf root:root 0755 (tmpfiles.d)" eq "$(mode /run/resolvconf)" "root:root 755"
for f in /usr/share/applications/tunnelkeeper-gui.desktop /etc/xdg/autostart/tunnelkeeper-gui.desktop; do
  check "$f installed" test -f "$f"
  check "desktop-file-validate $f clean" eq "$(desktop-file-validate "$f" 2>&1)" ""
done
for n in openvpn openconnect charon; do
  check "Engine $n root:root 0755" eq "$(mode "$libexec/$n")" "root:root 755"
done

# --- 3. unit as systemd sees it ----------------------------------------------------------------------
log "3. unit"
show() { systemctl show -p "$1" --value "$unit"; }
sorted() { tr ' ' '\n' <<<"$1" | grep . | LC_ALL=C sort | xargs; }
check "systemd-analyze verify clean" eq "$(systemd-analyze verify "/usr/lib/systemd/system/$unit" 2>&1)" ""
check "effective CapabilityBoundingSet" eq "$(sorted "$(show CapabilityBoundingSet)")" "$caps_want"
check "effective ProtectSystem=strict" eq "$(show ProtectSystem)" strict
check "effective NoNewPrivileges=yes" eq "$(show NoNewPrivileges)" yes
check "effective KillMode=mixed" eq "$(show KillMode)" mixed
check "effective ProtectKernelTunables=no (B9)" eq "$(show ProtectKernelTunables)" no
check "effective ReadWritePaths" eq "$(sorted "$(show ReadWritePaths)")" "-/run/resolvconf /etc /etc/tunnelkeeper/profiles /var/lib/tunnelkeeper"
# The resolvconf fallback needs /run/resolvconf bound writable, which happens only if it existed at the
# unit's start (missing: it falls through to the read-only /run and resolvconf -a fails with EROFS).
check "unit after sysinit.target (systemd-tmpfiles-setup)" contains " $(show After) " " sysinit.target "
check "/run/resolvconf writable in the unit's mount namespace" eq \
  "$(nsenter -t "$(show MainPID)" -m findmnt -no TARGET,OPTIONS -T /run/resolvconf | awk '{ split($2, o, ","); print $1, o[1] }')" "/run/resolvconf rw"

# --- 4. CLI ------------------------------------------------------------------------------------------
log "4. CLI"
check "tunnelkeeper status (root)" tunnelkeeper status
check "profile add --file (B3: Profile store writable under strict)" tunnelkeeper profile add ovpn --file "$work/ovpn.toml"
check "profile import --no-connect" tunnelkeeper profile import "$work/pkg-import.ovpn" --name pkg-import --no-connect
plist=$(tunnelkeeper profile list 2>&1 || true)
check "profile list shows ovpn" matches "$plist" '(^|[[:space:]])ovpn([[:space:]]|$)'
check "profile list shows pkg-import" matches "$plist" '(^|[[:space:]])pkg-import([[:space:]]|$)'
check "Profiles on disk in /etc/tunnelkeeper/profiles" test "$(find /etc/tunnelkeeper/profiles -type f | wc -l)" -ge 2
useradd --system --no-create-home --shell /usr/sbin/nologin "$probe_user"
probe_rc=0
probe=$(runuser -u "$probe_user" -- tunnelkeeper status 2>&1) || probe_rc=$?
check "non-member: non-zero exit ($probe_rc)" test "$probe_rc" -ne 0
check "non-member: usermod hint" contains "$probe" "sudo usermod -aG tunnelkeeper $probe_user"
userdel "$probe_user"

# --- lab route + control channel ---------------------------------------------------------------------
read -r _ _ up_gw _ up_dev _ < <(ip -4 route show default | head -1) || true
if [ -n "${SSH_CONNECTION:-}" ] && [ -n "${up_gw:-}" ]; then
  peer=${SSH_CONNECTION%% *}
  if [ "${peer#*:}" = "$peer" ] && ip -4 route get "$peer" | grep -q ' via '; then
    ip route add "$peer/32" via "$up_gw" dev "$up_dev"
    ctl_peer=$peer
  fi
fi
if [ -n "${SUDO_UID:-}" ] && [ "$SUDO_UID" != 0 ] && [ -n "${up_gw:-}" ]; then
  ip route add default via "$up_gw" dev "$up_dev" table "$ctl_table"
  ctl_rule="pref $ctl_table uidrange $SUDO_UID-$SUDO_UID lookup $ctl_table"
  # shellcheck disable=SC2086
  ip rule add $ctl_rule
fi
ip route add default via "$gw" dev "$veth" metric 10

links() { ip -o link show | awk -F': ' '{ sub(/@.*/, "", $2); print $2 }'; }
tuns() { links | grep -E '^tk[0-9]+$' || true; }
net_state() {
  ip -4 route show table main | LC_ALL=C sort
  ip -6 route show table main | sed -E 's/ expires [0-9]+sec//' | grep -Ev '^fe80::/64 dev tk[0-9]+ proto kernel' | LC_ALL=C sort
  links | LC_ALL=C sort
  dns_state
}
# resolvconf records: Debian resolvconf keeps one file each in /run/resolvconf/interface, openresolv lists them.
rc_records() {
  if [ -d /run/resolvconf/interface ]; then
    grep -r . /run/resolvconf/interface 2>/dev/null | LC_ALL=C sort || true
  else
    resolvconf -l 2>/dev/null || true
  fi
}
rc_record() { # <name>
  if [ -d /run/resolvconf/interface ]; then cat "/run/resolvconf/interface/$1" 2>/dev/null || true; else resolvconf -l "$1" 2>/dev/null || true; fi
}
dns_state() {
  if [ "$dns" = resolved ]; then
    resolvectl dns --no-pager
    resolvectl domain --no-pager
    return
  fi
  # Byte for byte, through a symlink (Debian resolvconf) as the resolver reads it.
  echo "resolv.conf: $(stat -c %F /etc/resolv.conf) $(sha256sum </etc/resolv.conf)"
  [ "$dns" != resolvconf ] || rc_records
  find /var/lib/tunnelkeeper -name 'dns-*' 2>/dev/null || true
}
base=$(net_state)
[ "$dns" = resolved ] || cp /etc/resolv.conf "$work/resolv.conf.base"
not_base_resolv() { ! cmp -s /etc/resolv.conf "$work/resolv.conf.base"; }
at_base() { [ "$(net_state)" = "$base" ]; }
until_base() { # <check>
  wait_for 10 at_base || fail "$1" "$(diff <(echo "$base") <(net_state) || true)"
  ok "$1"
}
engine_pids() {
  local p
  for p in /proc/[0-9]*; do
    [ "$(readlink "$p/exe" 2>/dev/null)" = "$libexec/openvpn" ] && echo "${p#/proc/}"
  done
  true
}
live_entries() {
  [ -f /var/lib/tunnelkeeper/journal ] || { echo 0; return; }
  jq -Rn '[inputs | fromjson?] as $l | ([$l[] | select(has("apply")) | .id] - [$l[] | select(has("done")) | .done]) | length' \
    </var/lib/tunnelkeeper/journal
}
# tunnel <profile> <field>: from 'status --json'.
tunnel() { tunnelkeeper status --json | jq -r --arg p "$1" --arg f "$2" '.[] | select(.profile == $p) | .[$f] // empty'; }
no_tunnel() { [ -z "$(tunnel ovpn id)" ]; }
erofs() { jctl | grep -Ei 'read-only file system|os error 30|EROFS' || true; }
# connect_up <check>: Full Tunnel to the fake, the prompt answered from $work/creds.
connect_up() {
  local rc=0
  bounded 60 "$work/creds" "$work/connect.out" env TUNNELKEEPER_KEYCHAIN=off tunnelkeeper connect ovpn --no-save || rc=$?
  [ "$rc" = 0 ] || fail "$1" "connect exit $rc" "$(cat "$work/connect.out")" "--- fake" "$(docker logs "$fake" 2>&1 | tail -15)"
  ok "$1"
  id=$(tunnel ovpn id)
  tun=$(tuns)
  check "state up" eq "$(tunnel ovpn state)" up
  check "one tun ($tun)" eq "$(grep -c . <<<"$tun")" 1
  # Positive control for the "no live entries" checks after teardown.
  check "state journal has live entries while up ($(live_entries))" test "$(live_entries)" -ge 1
}
teardown_checks() { # <phase>; journal since $cursor = this phase
  local j
  j=$(jctl)
  # B33: the Engine was stopped by the Daemon (requested), not killed with it by systemd. The journal
  # never names the fail reason, so this is the evidence (as L1 sigterm_teardown).
  check "$1: Engine exit was requested (B33)" matches "$j" 'Engine exited .*requested: true'
  check "$1: no unrequested Engine exit (B33)" lacks "$j" "requested: false"
  check "$1: no SIGKILLed Engine" lacks "$j" "signal: Some(9)"
  check "$1: Daemon reports kept=0 drained=true" matches "$j" 'run: stopped .*kept=0.*drained=true'
  check "$1: Deactivated successfully" contains "$j" "Deactivated successfully"
  until_base "$1: routes + DNS + links back to baseline"
  check "$1: no Engine process" eq "$(engine_pids)" ""
  check "$1: state journal has no live entries" eq "$(live_entries)" 0
}

# --- 5. Full Tunnel through the unit -----------------------------------------------------------------
log "5. Full Tunnel up"
check "Gateway reached via $veth" contains "$(ip route get "$gw")" "dev $veth"
connect_up "connect (Full) exits 0 once up"
epid=$(engine_pids)
check "one Engine from $libexec/openvpn" eq "$(grep -c . <<<"$epid")" 1
check "Engine in the unit's cgroup" contains "$(cat "/proc/$epid/cgroup")" "/system.slice/$unit"
check "V12 passed: 'Engine started' for pid $epid" matches "$(jctl | grep 'Engine started')" "pid=$epid\b"
check "no 'Engine refused'" lacks "$(jctl)" "Engine refused"
v4=$(ip -4 route show table main)
v6=$(ip -6 route show table main)
check "0.0.0.0/1 via $tun" matches "$v4" "^0\.0\.0\.0/1 dev $tun "
check "128.0.0.0/1 via $tun" matches "$v4" "^128\.0\.0\.0/1 dev $tun "
check "Gateway pin $gw via $veth" matches "$v4" "^$gw via $gw dev $veth "
check "IPv6 blackhole ::/1 via $tun" matches "$v6" "^::/1 dev $tun "
check "IPv6 blackhole 8000::/1 via $tun" matches "$v6" "^8000::/1 dev $tun "
case $dns in
  resolved)
    check "resolved DNS on $tun" contains "$(resolvectl dns "$tun")" 10.8.0.53
    check "resolved routing domain ~. on $tun" contains "$(resolvectl domain "$tun")" "~."
    check "resolved default-route on $tun" contains "$(resolvectl default-route "$tun")" yes
    ;;
  resolvconf)
    check "resolvconf record tunnelkeeper-$tun: nameserver 10.8.0.53" contains "$(rc_record "tunnelkeeper-$tun")" "nameserver 10.8.0.53"
    check "host /etc/resolv.conf: nameserver 10.8.0.53" matches "$(cat /etc/resolv.conf)" '^nameserver 10\.8\.0\.53$'
    if "$rc_bin" --version 2>&1 | grep -q openresolv; then
      check "openresolv (-x): /etc/resolv.conf has nameserver 10.8.0.53 only" eq "$(awk '$1 == "nameserver" { print $2 }' /etc/resolv.conf)" 10.8.0.53
    fi
    echo "info: /etc/resolv.conf nameservers in order: $(awk '$1 == "nameserver" { printf "%s ", $2 }' /etc/resolv.conf)"
    echo "info: resolvconf records: $(rc_records | tr '\n' ' ')"
    ;;
  file)
    check "host /etc/resolv.conf written by the Daemon" contains "$(cat /etc/resolv.conf)" "# tunnelkeeper: DNS of $tun"
    check "host /etc/resolv.conf: nameserver 10.8.0.53 only" eq "$(awk '$1 == "nameserver" { print $2 }' /etc/resolv.conf)" 10.8.0.53
    check "backup in the state dir = the original file" cmp "/var/lib/tunnelkeeper/dns-$tun.resolv.conf" "$work/resolv.conf.base"
    ;;
esac
[ "$dns" = resolved ] || check "state up without dns_unused" lacks "$(tunnelkeeper status --json)" dns_unused
check "B9: disable_ipv6 = 0 on $tun (written under the unit)" eq "$(cat "/proc/sys/net/ipv6/conf/$tun/disable_ipv6")" 0
check "disconnect" tunnelkeeper disconnect "$id"
check "Tunnel removed" wait_for 15 no_tunnel
until_base "disconnect: back to baseline"
check "no EROFS in the journal (step 5)" eq "$(erofs)" ""

if [ "$dns" != resolved ]; then
  # --- 5b. kill -9 with a Tunnel up: the next start reverts (V1) ------------------------------------
  log "5b. kill -9 of the Daemon with a Tunnel up ($dns): the restarted Daemon reverts"
  cursor=$(new_cursor)
  connect_up "connect"
  check "host /etc/resolv.conf differs from the baseline while up" not_base_resolv
  pid1=$(show MainPID)
  kill -9 "$pid1"
  restarted() { local p; p=$(show MainPID); [ "$p" != 0 ] && [ "$p" != "$pid1" ] && systemctl is-active -q "$unit"; }
  check "kill -9: unit restarted (Restart=on-failure)" wait_for 20 restarted
  check "kill -9: socket back" wait_for 10 test -S "$sock"
  until_base "kill -9: routes + DNS + links back to baseline (journal revert at start)"
  check "kill -9: host /etc/resolv.conf byte-identical to the baseline" cmp /etc/resolv.conf "$work/resolv.conf.base"
  check "kill -9: no Engine process" eq "$(engine_pids)" ""
  check "kill -9: state journal has no live entries" eq "$(live_entries)" 0
  check "kill -9: Tunnel gone" no_tunnel
  check "no EROFS in the journal (step 5b)" eq "$(erofs)" ""
fi

if [ "$dns" = resolvconf ] && "$rc_bin" --version 2>&1 | grep -q openresolv; then
  log "5c. openresolv signature mismatch negative test"
  cp /etc/resolv.conf "$work/resolv.conf.rcbak"
  printf 'nameserver 192.0.2.1\n' >/etc/resolv.conf
  cursor=$(new_cursor)
  rc_neg=0
  bounded 30 "$work/creds" "$work/connect.out" env TUNNELKEEPER_KEYCHAIN=off tunnelkeeper connect ovpn --no-save || rc_neg=$?
  check "openresolv signature mismatch: connect fails (exit $rc_neg)" test "$rc_neg" -ne 0 -a "$rc_neg" -ne 124
  neg_j=$(jctl)
  check "openresolv signature mismatch: journal names signature mismatch" contains "$neg_j" "signature mismatch"
  check "openresolv signature mismatch: journal names # Generated by resolvconf" contains "$neg_j" "# Generated by resolvconf"
  check "openresolv signature mismatch: no leftover keys or exclusive lock" test -z "$(find /run/resolvconf -name 'tunnelkeeper-*' 2>/dev/null)"
  fid=$(tunnel ovpn id)
  [ -z "$fid" ] || tunnelkeeper disconnect "$fid" >/dev/null 2>&1 || true
  check "openresolv signature mismatch: failed Tunnel gone" wait_for 15 no_tunnel
  cp "$work/resolv.conf.rcbak" /etc/resolv.conf
  until_base "openresolv signature mismatch: back to baseline"
fi

if [ "$dns" = file ]; then
  # --- 5c. resolv.conf replaced by rename while up (B40) ---------------------------------------------
  log "5c.1 host /etc/resolv.conf replaced by rename (sed -i keeping marker), then systemctl stop"
  cursor=$(new_cursor)
  connect_up "5c.1 connect"
  ino1=$(stat -c %i /etc/resolv.conf)
  sed -i '$a # tk-pkg-test: replaced by rename (sed -i)' /etc/resolv.conf
  ino2=$(stat -c %i /etc/resolv.conf)
  check "5c.1 host file replaced by rename (inode $ino1 -> $ino2)" test "$ino1" != "$ino2"
  check "5c.1 systemctl stop" systemctl stop "$unit"
  check "5c.1 no EROFS in journal" eq "$(erofs)" ""
  check "5c.1 host /etc/resolv.conf restored to baseline" cmp /etc/resolv.conf "$work/resolv.conf.base"
  check "5c.1 journal reports external edits overwritten" contains "$(jctl)" "external edits"
  check "5c.1 live_entries = 0" eq "$(live_entries)" 0
  check "5c.1 backup and applied files gone" test -z "$(find /var/lib/tunnelkeeper -name 'dns-*' 2>/dev/null)"
  check "5c.1 systemctl start" systemctl start "$unit"
  check "5c.1 socket back" wait_for 10 test -S "$sock"
  until_base "5c.1 back to baseline"

  log "5c.2 host /etc/resolv.conf replaced by foreign program (without marker), then systemctl stop"
  cursor=$(new_cursor)
  connect_up "5c.2 connect"
  ino1=$(stat -c %i /etc/resolv.conf)
  foreign=$(mktemp /etc/resolv.conf.tkpkg.XXXXXX)
  chmod 0644 "$foreign"
  printf 'nameserver 8.8.8.8\n' >"$foreign"
  mv "$foreign" /etc/resolv.conf
  ino2=$(stat -c %i /etc/resolv.conf)
  check "5c.2 host file replaced by mv (inode $ino1 -> $ino2)" test "$ino1" != "$ino2"
  check "5c.2 systemctl stop" systemctl stop "$unit"
  check "5c.2 no EROFS in journal" eq "$(erofs)" ""
  check "5c.2 host /etc/resolv.conf keeps foreign nameserver 8.8.8.8" eq "$(cat /etc/resolv.conf)" "nameserver 8.8.8.8"
  check "5c.2 journal reports foreign replacement kept" contains "$(jctl)" "replaced by another program"
  check "5c.2 live_entries = 0" eq "$(live_entries)" 0
  check "5c.2 backup and applied files gone" test -z "$(find /var/lib/tunnelkeeper -name 'dns-*' 2>/dev/null)"
  cat "$work/resolv.conf.base" >/etc/resolv.conf
  check "5c.2 systemctl start" systemctl start "$unit"
  check "5c.2 socket back" wait_for 10 test -S "$sock"
  until_base "5c.2 back to baseline"
fi

# --- 6. V12 negative ---------------------------------------------------------------------------------
log "6. V12: tampered Engine refused"
engine_bak=$work/openvpn.orig
cp -a "$libexec/openvpn" "$engine_bak"
printf '\0' >>"$libexec/openvpn"
cursor=$(new_cursor)
rc6=0
bounded 30 "$work/creds" "$work/connect.out" env TUNNELKEEPER_KEYCHAIN=off tunnelkeeper connect ovpn --no-save || rc6=$?
check "connect fails (exit $rc6)" test "$rc6" -ne 0 -a "$rc6" -ne 124
refused=$(jctl | grep 'Engine refused (V12)' || true)
check "Daemon logs 'Engine refused (V12)'" test -n "$refused"
check "refused: sha256 differs from embedded hash" contains "$refused" "sha256 differs from embedded hash"
# The API has no engine-refused reason: a refused Engine fails the Tunnel as engine_crashed.
check "Tunnel failed (reason $(tunnel ovpn reason))" eq "$(tunnel ovpn state)" failed
check "no Engine process" eq "$(engine_pids)" ""
cp -a "$engine_bak" "$libexec/openvpn"
rm -f "$engine_bak"
engine_bak=
if [ "$mode" = deb ]; then
  check "dpkg --verify tunnelkeeper clean" eq "$(dpkg --verify tunnelkeeper 2>&1)" ""
else
  check "pacman -Qkk tunnelkeeper-bin clean" pacman -Qkk tunnelkeeper-bin
fi
fid=$(tunnel ovpn id)
[ -z "$fid" ] || tunnelkeeper disconnect "$fid" >/dev/null 2>&1 || true
check "failed Tunnel gone" wait_for 15 no_tunnel
until_base "V12: back to baseline"
check "no EROFS in the journal (step 6)" eq "$(erofs)" ""

# --- 7. systemctl stop with a Tunnel up --------------------------------------------------------------
log "7. systemctl stop with a Tunnel up"
cursor=$(new_cursor)
connect_up "connect again"
check "systemctl stop" systemctl stop "$unit"
check "unit result success" eq "$(show Result)" success
teardown_checks "stop"
check "no EROFS in the journal (step 7)" eq "$(erofs)" ""

# --- 7b. (pacman) upgrade over a running Daemon --------------------------------------------------------
# M3: the install script stops a running Daemon before the files change (V12: the old Daemon would refuse
# the new Engines) and starts it after; a reinstall of the same packages runs the upgrade scriptlets.
if [ "$mode" = pacman ]; then
  log "7b. pacman -U the installed packages again with a Tunnel up"
  check "systemctl start" systemctl start "$unit"
  check "socket back" wait_for 10 test -S "$sock"
  cursor=$(new_cursor)
  connect_up "connect"
  pid1=$(show MainPID)
  up_out=$(pacman -U --noconfirm "${pkgs[@]}" 2>&1) || fail "pacman -U over a running Daemon" "$up_out"
  ok "pacman -U over a running Daemon"
  check "pre_upgrade stopped the Daemon" contains "$up_out" "stopping the Daemon for the upgrade"
  check "post_upgrade started it again" contains "$up_out" "starting the upgraded Daemon"
  teardown_checks "upgrade"
  check "upgrade: unit active after" wait_for 10 systemctl is-active -q "$unit"
  pid2=$(show MainPID)
  check "upgrade: new Daemon (pid $pid1 -> $pid2)" test "$pid1" != "$pid2" -a "$pid2" != 0
  check "upgrade: restart marker gone" test ! -e /run/tunnelkeeper-upgrade-restart
  check "upgrade: socket back" wait_for 10 test -S "$sock"
  cursor=$(new_cursor)
  connect_up "upgrade: connect with the new Daemon"
  check "upgrade: V12 passed for the new Daemon" lacks "$(jctl)" "Engine refused"
  check "upgrade: disconnect" tunnelkeeper disconnect "$id"
  check "upgrade: Tunnel removed" wait_for 15 no_tunnel
  until_base "upgrade: back to baseline"
fi

# --- 8. apt-get remove with a Tunnel up --------------------------------------------------------------
log "8. apt-get remove with a Tunnel up"
check "systemctl start" systemctl start "$unit"
check "socket back" wait_for 10 test -S "$sock"
cursor=$(new_cursor)
connect_up "connect"
if [ "$mode" = deb ]; then
  check "apt-get remove" apt-get remove -y -q tunnelkeeper tunnelkeeper-gui
else
  check "pacman -Rns" pacman -Rns --noconfirm tunnelkeeper-gui-bin tunnelkeeper-bin
fi
teardown_checks "remove"
check "unit not active" eq "$(systemctl is-active "$unit" 2>&1 || true)" inactive
st=$(systemctl is-enabled "$unit" 2>&1 || true)
check "unit not enabled ($st)" test "$st" != enabled
check "unit file gone" test ! -e "/usr/lib/systemd/system/$unit"
check "remove keeps /etc/tunnelkeeper/profiles + Profiles" test "$(find /etc/tunnelkeeper/profiles -type f | wc -l)" -ge 2
check "remove keeps /var/lib/tunnelkeeper" test -d /var/lib/tunnelkeeper
check "remove keeps the group" getent group tunnelkeeper
if [ "$mode" = pacman ]; then
  ip route del default via "$gw" dev "$veth" metric 10
  rm -rf "$marker_dir"
  echo "linux_package_test (pacman): steps 2-8 passed in ${SECONDS}s"
  exit 0
fi
check "remove: clean stop, no teardown-incomplete marker" test ! -e /var/lib/tunnelkeeper/teardown-incomplete

# --- 8b. install again after remove ------------------------------------------------------------------
# M1: remove does not disable, so installing again enables + starts the unit; one the admin disabled
# before the remove stays disabled.
log "8b. install again after remove"
check "apt-get install again" apt-get install -y -q tunnelkeeper tunnelkeeper-gui
check "reinstall: unit enabled" eq "$(systemctl is-enabled "$unit" 2>&1 || true)" enabled
check "reinstall: unit active" wait_for 10 systemctl is-active -q "$unit"
check "reinstall: socket back" wait_for 10 test -S "$sock"
plist=$(tunnelkeeper profile list 2>&1 || true)
check "reinstall: Profile store intact (ovpn)" matches "$plist" '(^|[[:space:]])ovpn([[:space:]]|$)'
check "reinstall: Profile store intact (pkg-import)" matches "$plist" '(^|[[:space:]])pkg-import([[:space:]]|$)'
check "systemctl disable --now" systemctl disable --now "$unit"
check "apt-get remove (unit disabled)" apt-get remove -y -q tunnelkeeper tunnelkeeper-gui
check "apt-get install again (unit was disabled)" apt-get install -y -q tunnelkeeper tunnelkeeper-gui
sleep 1
check "reinstall: admin-disabled unit stays disabled" eq "$(systemctl is-enabled "$unit" 2>&1 || true)" disabled
check "reinstall: admin-disabled unit stays inactive" eq "$(systemctl is-active "$unit" 2>&1 || true)" inactive
check "apt-get remove" apt-get remove -y -q tunnelkeeper tunnelkeeper-gui

# --- 9. purge ----------------------------------------------------------------------------------------
log "9. purge"
check "apt-get purge" apt-get purge -y -q tunnelkeeper tunnelkeeper-gui
check "both not installed" eq "$(pkg_status tunnelkeeper)$(pkg_status tunnelkeeper-gui)" ""
check "/etc/tunnelkeeper gone" test ! -e /etc/tunnelkeeper
check "/var/lib/tunnelkeeper gone" test ! -e /var/lib/tunnelkeeper
check "no unit symlink left in /etc/systemd/system" eq "$(find /etc/systemd/system -name "$unit")" ""
check "purge keeps the group (Debian policy)" getent group tunnelkeeper
check "no tun left" eq "$(tuns)" ""
ip route del default via "$gw" dev "$veth" metric 10
rm -f "$list" "$keyring" /var/lib/apt/lists/*"$apt_lists"_*
gpgconf --kill all
rm -rf "$apt_repo" "$GNUPGHOME"
check "sources entry + key removed" test ! -e "$list" -a ! -e "$keyring"
check "no apt lists of the test repo left" eq "$(find /var/lib/apt/lists -name "*$apt_lists*")" ""
check "repo temp dir removed" test ! -e "$apt_repo"

# --- 10. reinstall, then upgrade over it -------------------------------------------------------------
log "10. reinstall + upgrade (dpkg -i over it)"
check "apt-get install the .debs" apt-get install -y -q "${debs[@]}"
check "active after install" wait_for 10 systemctl is-active -q "$unit"
pid1=$(show MainPID)
check "dpkg -i over an enabled install" dpkg -i "${debs[@]}"
check "enabled: active after upgrade" wait_for 10 systemctl is-active -q "$unit"
pid2=$(show MainPID)
check "upgrade restarted the Daemon (pid $pid1 -> $pid2)" test "$pid1" != "$pid2" -a "$pid2" != 0
check "systemctl disable --now" systemctl disable --now "$unit"
check "dpkg -i over a disabled install" dpkg -i "${debs[@]}"
sleep 1
check "disabled: inactive after upgrade" eq "$(systemctl is-active "$unit" 2>&1 || true)" inactive
check "disabled: still disabled after upgrade" eq "$(systemctl is-enabled "$unit" 2>&1 || true)" disabled
check "final purge" apt-get purge -y -q tunnelkeeper tunnelkeeper-gui
check "final: nothing installed, dirs gone" eq "$(pkg_status tunnelkeeper)$(pkg_status tunnelkeeper-gui)$(ls -d /etc/tunnelkeeper /var/lib/tunnelkeeper 2>/dev/null)" ""
rm -rf "$marker_dir"

echo "linux_package_test: all passed in ${SECONDS}s"
