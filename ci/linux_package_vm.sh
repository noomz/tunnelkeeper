#!/usr/bin/env bash
# T35 install test of the Linux packages in a full VM under real systemd (SPEC §C.pkg Linux, §C.arch
# Linux): no container runtime drop-in can switch the unit's sandbox off here. Ubuntu 24.04 or Debian 13
# runs ci/linux_package_test.sh on the .debs; Arch runs 'pacman -U' on the AUR packages, checks the Arch
# conventions (group from sysusers, unit not enabled, post_install hints), 'systemctl enable --now', then
# TK_PKG_MODE=pacman ci/linux_package_test.sh (steps 2-8, ending with pacman -Rns with a Tunnel up).
# Each runs TK_PKG_VM_RUNS times in a row, then prints the unit's sandbox as systemd and the kernel see it.
#
#   ci/linux_package_vm.sh ubuntu-24.04|debian-13 <dir with the amd64 .debs>
#   ci/linux_package_vm.sh arch <dir with tunnelkeeper-bin-*.pkg.tar.zst + tunnelkeeper-gui-bin-*.pkg.tar.zst>
#
# TK_PKG_DNS (default resolved) sets the VM's DNS backend before the test and is passed to it (see
# ci/linux_package_test.sh): resolvconf = debian-13 with Debian's resolvconf or arch with openresolv,
# systemd-resolved stopped + masked, the uplink's servers fed in as a DHCP client would (arch: only after
# the Daemon started, so nothing but the package's tmpfiles.d entry creates /run/resolvconf first, as on a
# boot before any resolvconf call; until then /etc/resolv.conf is openresolv's file from an earlier boot); file = debian-13
# without resolved, resolvconf or NetworkManager, /etc/resolv.conf a plain file (TK_PKG_VM_KEEP_RESOLVED=1:
# systemd-resolved stays installed, masked, so its resolvconf shim is there). Both then probe
# 'resolvconf -a' / the in-place write under the unit's sandbox once more after the runs.
#
# Needs /dev/kvm, qemu-system-x86_64, qemu-img, xorriso (or genisoimage / mkisofs), x86_64 host, network.
# The repo's ci/ + packaging/ and the packages go in on the cloud-init ISO (no 9p: the Ubuntu cloud
# kernel may lack it); the log + exit code come back as a tar written to a raw scratch disk (vdb), so
# console noise (getty, printk) cannot lose the verdict. The serial console only shows progress.
# Images: the distro's current cloud image, checked against the distro's checksum file, kept in
# $TK_PKG_VM_DIR/images for re-runs.
# Env: TK_PKG_VM_DIR (work dir, on disk with 12 GiB free; not a tmpfs; default target/pkg-vm),
#      TK_PKG_VM_MEM (default 6G), TK_PKG_VM_CPUS (default 6), TK_PKG_VM_RUNS (default 2),
#      TK_PKG_VM_TIMEOUT (seconds, default 3600: then the VM is killed and the run fails), TK_PKG_DNS,
#      TK_PKG_VM_REBOOT (1 = after runs pass, install packages and run a real systemctl reboot, then
#                        verify systemd-tmpfiles-setup.service -> tunnelkeeper.service + Full Tunnel DNS).
set -euo pipefail

distro=${1:?usage: $0 ubuntu-24.04|debian-13|arch <package dir>}
pkgs=${2:?usage: $0 ubuntu-24.04|debian-13|arch <package dir>}
repo=$(cd "$(dirname "$0")/.." && pwd)
log() { printf '== pkg-vm: %s\n' "$*" >&2; }
die() { printf 'pkg-vm: %s\n' "$*" >&2; exit 2; }

[ -e /dev/kvm ] || die "no /dev/kvm"
[ "$(uname -m)" = x86_64 ] || die "x86_64 hosts only"
[ -d "$pkgs" ] || die "no package dir $pkgs"
root=${TK_PKG_VM_DIR:-$repo/target/pkg-vm}
dns=${TK_PKG_DNS:-resolved}
case "$distro:$dns" in
  *:resolved) work=$root/$distro ;;
  debian-13:file) work=$root/$distro-$dns${TK_PKG_VM_KEEP_RESOLVED:+-keep} ;;
  debian-13:resolvconf | arch:resolvconf) work=$root/$distro-$dns ;;
  *) die "TK_PKG_DNS=$dns not supported on $distro (resolvconf: debian-13, arch; file: debian-13)" ;;
esac
images=$root/images
mkdir -p "$work" "$images"
avail_kb=$(df -Pk "$work" | awk 'NR == 2 {print $4}')
[ "$avail_kb" -ge $((12 * 1024 * 1024)) ] || die "$work needs 12 GiB free; set TK_PKG_VM_DIR to a roomier disk"
runs=${TK_PKG_VM_RUNS:-2}

case "$distro" in
  ubuntu-24.04)
    base=https://cloud-images.ubuntu.com/noble/current
    image=noble-server-cloudimg-amd64.img
    sums=$base/SHA256SUMS sum=sha256sum
    packages="docker.io docker-buildx systemd-resolved gnupg dpkg-dev xz-utils desktop-file-utils jq iproute2 util-linux"
    want_pkgs="tunnelkeeper_*_amd64.deb tunnelkeeper-gui_*_amd64.deb"
    ;;
  debian-13)
    base=https://cloud.debian.org/images/cloud/trixie/latest
    image=debian-13-generic-amd64.qcow2
    sums=$base/SHA512SUMS sum=sha512sum
    # docker-buildx: as ci/l1/vm.sh. The image ships systemd-resolved, not enabled.
    packages="docker.io docker-buildx systemd-resolved gnupg dpkg-dev xz-utils desktop-file-utils jq iproute2 util-linux"
    # Without resolved: not listed here; run.sh masks it, and installing resolvconf (conflicts) or
    # TK_PKG_DNS=file (purge) removes the image's copy.
    [ "$dns" = resolved ] || packages=${packages/ systemd-resolved/}
    want_pkgs="tunnelkeeper_*_amd64.deb tunnelkeeper-gui_*_amd64.deb"
    ;;
  arch)
    base=https://geo.mirror.pkgbuild.com/images/latest
    image=Arch-Linux-x86_64-cloudimg.qcow2
    sums=$base/$image.SHA256 sum=sha256sum
    packages="docker docker-buildx desktop-file-utils jq iproute2 util-linux"
    want_pkgs="tunnelkeeper-bin-*-x86_64.pkg.tar.zst tunnelkeeper-gui-bin-*-x86_64.pkg.tar.zst"
    ;;
  *) die "unknown distro $distro (ubuntu-24.04, debian-13, arch)" ;;
esac

rm -rf "$work/seed" "$work/console.log"
mkdir -p "$work/seed/tk/pkgs"
for p in $want_pkgs; do
  # shellcheck disable=SC2206 # $p is a glob
  f=("$pkgs"/$p)
  [ "${#f[@]}" = 1 ] && [ -f "${f[0]}" ] || die "want exactly one $pkgs/$p"
  cp "${f[0]}" "$work/seed/tk/pkgs/"
done
tar -C "$repo" -cf "$work/seed/tk/repo.tar" ci packaging

if [ ! -f "$images/$image" ]; then
  log "fetch $image"
  curl -fsSL --retry 3 -o "$images/$image.part" "$base/$image"
  curl -fsSL --retry 3 -o "$images/$image.sums" "$sums"
  want=$(grep -E "[ *]$image\$" "$images/$image.sums" | cut -d' ' -f1)
  [ -n "$want" ] || die "$image not in $sums"
  [ "$($sum "$images/$image.part" | cut -d' ' -f1)" = "$want" ] || die "$image checksum mismatch"
  mv "$images/$image.part" "$images/$image"
fi
rm -f "$work/disk.qcow2" "$work/out.img" "$work/pkg.log" "$work/exit"
qemu-img create -q -f raw "$work/out.img" 64M
qemu-img create -q -f qcow2 -b "$images/$image" -F qcow2 "$work/disk.qcow2" 40G

# Runs as root in the VM from /root/tk; everything goes to the serial console.
cat >"$work/seed/tk/run.sh" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
distro=$1 runs=$2 dns=$3 keep_resolved=$4 reboot=${5:-0}
export TK_PKG_DNS=$dns
cd /root/tk || exit 2
mkdir -p repo && tar -C repo -xf repo.tar && cd repo || exit 2
pkgs=/root/tk/pkgs
unit=tunnelkeeper.service
# This VM is thrown away: linux_package_test.sh pacman mode refuses to run without it.
export TK_PKG_THROWAWAY=1
sandbox() {
  local pid rc=0
  echo "--- sandbox: systemctl show $unit"
  systemctl show -p ProtectSystem,NoNewPrivileges,PrivateTmp,CapabilityBoundingSet,ReadWritePaths,ProtectKernelTunables,KillMode,StateDirectory,RuntimeDirectory "$unit"
  pid=$(systemctl show -p MainPID --value "$unit")
  echo "--- sandbox: kernel view of MainPID $pid"
  grep -E '^(CapBnd|CapEff|NoNewPrivs)' "/proc/$pid/status"
  for p in / /usr /etc /etc/tunnelkeeper/profiles /var/lib/tunnelkeeper /tmp /etc/resolv.conf /run/resolvconf; do
    printf '%-28s %s\n' "$p" "$(nsenter -t "$pid" -m findmnt -no OPTIONS -T "$p" | cut -d, -f1)"
  done
  # ProtectSystem=strict keeps /usr read-only (EROFS). B40: /etc is rw (not -/etc/resolv.conf)
  # so host replace-by-rename of /etc/resolv.conf never pins an unlinked inode.
  nsenter -t "$pid" -m touch /usr/tk-pkg-probe 2>&1 | sed 's/^/write \/usr (expect EROFS): /'
  if nsenter -t "$pid" -m touch /usr/tk-pkg-probe 2>/dev/null; then
    echo "FAIL /usr writable inside $unit mount namespace"
    rm -f /usr/tk-pkg-probe
    rc=1
  fi
  if nsenter -t "$pid" -m touch /etc/tk-pkg-probe 2>&1; then
    echo "write /etc: ok (B40)"
    rm -f /etc/tk-pkg-probe
  else
    echo "FAIL /etc not writable inside $unit mount namespace"
    rc=1
  fi
  touch /tmp/tk-pkg-host-probe
  echo "PrivateTmp: host /tmp file visible inside: $(nsenter -t "$pid" -m test -e /tmp/tk-pkg-host-probe && echo yes || echo no)"
  rm -f /tmp/tk-pkg-host-probe
  return "$rc"
}
ok_if() { # <check> <cmd...>
  local name=$1
  shift
  if "$@"; then echo "ok   $name"; else echo "FAIL $name"; return 1; fi
}
arch_install() { # one Arch run: pacman -U, Arch conventions, enable --now, test steps 2-8, leftovers
  local out grp rc=0
  # linux_package_test.sh pacman mode runs only with this marker (written before anything is installed).
  mkdir -p /var/lib/tk-pkg-test && echo "linux_package_vm $(date -u +%FT%TZ)" >/var/lib/tk-pkg-test/owner
  [ "$dns" != resolvconf ] || echo "/run/resolvconf before pacman -U: $(ls -dA /run/resolvconf 2>/dev/null || echo missing)"
  out=$(pacman -U --noconfirm "$pkgs"/*.pkg.tar.zst 2>&1) || { echo "$out"; echo "FAIL pacman -U"; return 1; }
  printf '%s\n' "$out" | tail -12
  if [ "$dns" = resolvconf ]; then
    # Created by pacman's tmpfiles hook from the package's tmpfiles.d entry (openresolv would add keys/, metrics/).
    ok_if "/run/resolvconf after pacman -U: $(stat -c '%U:%G %a' /run/resolvconf 2>&1), entries: $(ls -A /run/resolvconf 2>&1 | xargs)" \
      test -d /run/resolvconf || rc=1
  fi
  grp=$(getent group tunnelkeeper) || { echo "FAIL no group tunnelkeeper"; return 1; }
  echo "ok   group (sysusers): $grp"
  ok_if "group has no members" test -z "$(cut -d: -f4 <<<"$grp")" || rc=1
  ok_if "unit not enabled ($(systemctl is-enabled $unit 2>&1))" test "$(systemctl is-enabled $unit 2>&1)" = disabled || rc=1
  ok_if "unit not started ($(systemctl is-active $unit 2>&1))" test "$(systemctl is-active $unit 2>&1)" = inactive || rc=1
  ok_if "post_install hint: enable --now" grep -q 'systemctl enable --now tunnelkeeper.service' <<<"$out" || rc=1
  ok_if "post_install hint: usermod" grep -q 'usermod -aG tunnelkeeper' <<<"$out" || rc=1
  systemctl enable --now $unit || { echo "FAIL enable --now"; return 1; }
  for _ in $(seq 50); do [ -S /run/tunnelkeeper/tunnelkeeper.sock ] && break; sleep 0.2; done
  echo "ok?  after enable --now: $(systemctl is-active $unit), socket $(stat -c '%U:%G %a' /run/tunnelkeeper/tunnelkeeper.sock)"
  if [ "$dns" = resolvconf ] && [ -z "$(resolvconf -l "$rc_up.dhcp" 2>/dev/null)" ]; then
    printf '%s\n' "$rc_servers" | resolvconf -a "$rc_up.dhcp" || { echo "FAIL resolvconf -a $rc_up.dhcp"; return 1; }
    echo "fed $rc_up.dhcp after the Daemon started"
  fi
  [ "$runs_done" = 0 ] && { sandbox || rc=1; }
  TK_PKG_MODE=pacman ./ci/linux_package_test.sh "$pkgs" || rc=$?
  echo "--- after pacman -Rns: left on disk"
  pacman -Q tunnelkeeper-bin tunnelkeeper-gui-bin 2>&1 | sed 's/^/  /'
  for p in /etc/tunnelkeeper /var/lib/tunnelkeeper /run/tunnelkeeper /usr/libexec/tunnelkeeper /usr/lib/sysusers.d/tunnelkeeper.conf; do
    if [ -e "$p" ]; then find "$p" -printf '  present: %M %u:%g %p\n'; else echo "  gone:    $p"; fi
  done
  echo "  group: $(getent group tunnelkeeper || echo gone)"
  # Leave the VM as a fresh one for the next run.
  rm -rf /etc/tunnelkeeper /var/lib/tunnelkeeper
  groupdel tunnelkeeper 2>/dev/null
  return "$rc"
}
# TK_PKG_DNS backends other than resolved: switch the host over, keeping name lookups working (the test
# pulls images and Debian packages) by feeding the current upstream servers in as a DHCP client would.
dns_setup() {
  local servers up
  [ "$dns" != resolved ] || return 0
  echo "--- dns setup ($dns)"
  if [ -f /run/systemd/resolve/resolv.conf ]; then
    servers=$(grep '^nameserver' /run/systemd/resolve/resolv.conf)
  else
    servers=$(grep '^nameserver' /etc/resolv.conf | grep -v ' 127\.0\.0\.53$')
  fi
  [ -n "$servers" ] || { echo "FAIL dns setup: no upstream nameserver"; return 1; }
  up=$(ip -4 route show default | awk '{ print $5; exit }')
  case "$distro:$dns" in
    debian-13:resolvconf) DEBIAN_FRONTEND=noninteractive apt-get install -y -qq resolvconf >/dev/null || { echo "FAIL apt-get install resolvconf"; return 1; } ;;
    arch:resolvconf) pacman -S --noconfirm --needed openresolv >/dev/null || { echo "FAIL pacman -S openresolv"; return 1; } ;;
  esac
  if systemctl cat systemd-resolved.service >/dev/null 2>&1; then
    systemctl disable --now systemd-resolved 2>&1 | tail -2
    systemctl mask systemd-resolved 2>&1 | tail -1 # nothing D-Bus-activates it again
  fi
  if [ "$dns" = file ] && [ "$keep_resolved" != 1 ] && dpkg -s systemd-resolved >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq systemd-resolved >/dev/null || { echo "FAIL purge systemd-resolved"; return 1; }
  fi
  case $dns in
    file)
      if [ -L /etc/resolv.conf ] || [ ! -f /etc/resolv.conf ]; then rm -f /etc/resolv.conf; printf '%s\n' "$servers" >/etc/resolv.conf; fi
      rc_servers=$servers rc_up=$up
      ;;
    resolvconf)
      if [ "$distro" = arch ]; then
        # No resolvconf call before the Daemon starts (arch_install feeds $up.dhcp after it). Until then
        # the state after a reboot: openresolv's last /etc/resolv.conf (its signature line first, else
        # it refuses to rewrite the file), /run/resolvconf gone.
        rm -f /etc/resolv.conf
        printf '# Generated by resolvconf\n%s\n' "$servers" >/etc/resolv.conf
        rc_servers=$servers rc_up=$up
      else
        printf '%s\n' "$servers" | resolvconf -a "$up.dhcp" || { echo "FAIL resolvconf -a $up.dhcp"; return 1; }
        rc_servers=$servers rc_up=$up
      fi
      ;;
  esac
  echo "resolved: $(systemctl is-enabled systemd-resolved 2>&1 | head -1) / $(systemctl is-active systemd-resolved 2>&1)"
  echo "NetworkManager: $(systemctl is-active NetworkManager 2>&1)"
  for p in /usr/sbin/resolvconf /sbin/resolvconf /usr/bin/resolvconf; do [ ! -e "$p" ] || echo "resolvconf: $p -> $(readlink -f "$p")"; done
  echo "/etc/resolv.conf: $(stat -c %F /etc/resolv.conf) $(readlink /etc/resolv.conf)"
  sed 's/^/  /' /etc/resolv.conf
  [ ! -d /run/resolvconf ] || find /run/resolvconf | sed 's/^/  run: /'
  if getent hosts deb.debian.org >/dev/null || getent hosts archlinux.org >/dev/null; then echo "name lookups: ok"; else echo "FAIL name lookups after the switch"; return 1; fi
}
# After the runs: the fallback once more under the unit's sandbox, from the state a fresh boot has before
# anything ran resolvconf (/run/resolvconf missing), and as the runs had it.
dns_probe() {
  local props=(-p ProtectSystem=strict -p PrivateTmp=yes -p "ReadWritePaths=/etc -/run/resolvconf")
  [ "$dns" = resolvconf ] || return 0
  echo "--- probe: resolvconf -a under the unit's sandbox, /run/resolvconf present"
  systemd-run --wait --pipe -q "${props[@]}" sh -c 'echo nameserver 192.0.2.1 | resolvconf -a tkprobe0; echo "exit $?"; resolvconf -d tkprobe0; echo "exit -d $?"' 2>&1
  echo "--- probe: the same with /run/resolvconf missing (fresh boot, nothing ran resolvconf yet)"
  mv /run/resolvconf /run/resolvconf.keep
  systemd-run --wait --pipe -q "${props[@]}" sh -c 'echo nameserver 192.0.2.1 | resolvconf -a tkprobe0; echo "exit $?"' 2>&1
  if [ -d /run/resolvconf ]; then find /run/resolvconf | sed 's/^/  run: /'; else echo "  /run/resolvconf still missing"; fi
  rm -rf /run/resolvconf
  mv /run/resolvconf.keep /run/resolvconf
}
prepare_reboot() {
  echo "=== Boot 1: preparing packages and tk-pkg-reboot.service for real reboot ($distro/$dns)"
  if [ "$distro" = arch ]; then
    mkdir -p /var/lib/tk-pkg-test && echo "linux_package_vm $(date -u +%FT%TZ)" >/var/lib/tk-pkg-test/owner
    pacman -U --noconfirm "$pkgs"/*.pkg.tar.zst >/dev/null || { echo "FAIL Boot 1 pacman -U"; return 1; }
    systemctl enable tunnelkeeper.service || { echo "FAIL Boot 1 enable tunnelkeeper"; return 1; }
    if [ "$dns" = resolvconf ]; then
      rm -f /etc/resolv.conf
      printf '# Generated by resolvconf\n%s\n' "$rc_servers" >/etc/resolv.conf
    fi
  else
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$pkgs"/*.deb >/dev/null || { echo "FAIL Boot 1 apt-get install"; return 1; }
    if [ "$dns" = file ]; then
      printf '%s\n' "$rc_servers" >/etc/resolv.conf
    fi
  fi
  cat >/root/tk/reboot.env <<REBOOTENV
distro=$(printf %q "$distro")
dns=$(printf %q "$dns")
rc_up=$(printf %q "$rc_up")
rc_servers=$(printf %q "$rc_servers")
REBOOTENV
  cat >/root/tk/reboot_boot2.sh <<'BOOT2'
#!/usr/bin/env bash
set -uo pipefail
tail -f /var/tmp/pkg.log >/dev/ttyS0 2>/dev/null &
tail_pid=$!
exec >>/var/tmp/pkg.log 2>&1
# shellcheck disable=SC1091
source /root/tk/reboot.env

rc=0
finish() {
  local code=${1:-$rc}
  set +e
  rm -f /var/tmp/tk-rebooting
  echo "$code" >/var/tmp/exit
  kill "$tail_pid" 2>/dev/null
  wait "$tail_pid" 2>/dev/null
  tar -C /var/tmp -cf /dev/vdb pkg.log exit
  sync
  systemctl poweroff
}
trap 'finish "$rc"' EXIT

echo "=== Boot 2 ($distro/$dns): verifying systemd-tmpfiles-setup -> tunnelkeeper.service"
unit=tunnelkeeper.service
sock=/run/tunnelkeeper/tunnelkeeper.sock
fake=tk-pkg-fake
veth=tkpkg0
gw=10.231.0.1
client=10.231.0.2
user_name=alice
pass=pkg-secret-Rk4mWq9z

check2() {
  local name=$1 out
  shift
  if out=$("$@" 2>&1); then echo "ok   boot2: $name"; else echo "FAIL boot2: $name"; printf '%s\n' "$out"; rc=1; return 1; fi
}

wait_for2() {
  local n=$(($1 * 5))
  shift
  while ! "$@" >/dev/null 2>&1; do
    n=$((n - 1))
    [ "$n" -gt 0 ] || return 1
    sleep 0.2
  done
}

check2 "tunnelkeeper.service active after reboot" systemctl is-active -q "$unit" || exit 1
check2 "daemon socket exists after reboot" wait_for2 15 test -S "$sock" || exit 1
pid=$(systemctl show -p MainPID --value "$unit")
check2 "MainPID nonzero ($pid)" test -n "$pid" -a "$pid" != 0 || exit 1
if [ "$dns" = resolvconf ]; then
  # Before any resolvconf -a call: systemd-tmpfiles-setup.service must have created /run/resolvconf on fresh /run tmpfs.
  check2 "/run/resolvconf exists on fresh /run tmpfs" test -d /run/resolvconf || exit 1
  mnt_rc=$(nsenter -t "$pid" -m findmnt -no TARGET,OPTIONS -T /run/resolvconf | awk '{ split($2, o, ","); print $1, o[1] }')
  check2 "/run/resolvconf is rw in $unit mount namespace ($mnt_rc)" test "$mnt_rc" = "/run/resolvconf rw" || exit 1
fi
mnt_etc=$(nsenter -t "$pid" -m findmnt -no TARGET,OPTIONS -T /etc | awk '{ split($2, o, ","); print $1, o[1] }')
check2 "/etc is rw in $unit mount namespace ($mnt_etc)" test "$mnt_etc" = "/etc rw" || exit 1
mnt_usr=$(nsenter -t "$pid" -m findmnt -no OPTIONS -T /usr | cut -d, -f1)
check2 "/usr is ro in $unit mount namespace ($mnt_usr)" test "$mnt_usr" = ro || exit 1

echo "=== Boot 2: recreating lab + testing Full Tunnel DNS"
docker rm -f "$fake" >/dev/null 2>&1 || true
docker run -d --name "$fake" --network none --cap-add NET_ADMIN --device /dev/net/tun \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 -e FAKE_USER="$user_name" -e FAKE_PASS="$pass" tk-l1-openvpn >/dev/null || { echo "FAIL boot2: docker run"; rc=1; exit 1; }
fpid=$(docker inspect -f '{{.State.Pid}}' "$fake")
ip link del "$veth" 2>/dev/null || true
ip link add "$veth" type veth peer name gw0 netns "$fpid"
ip addr add "$client/24" dev "$veth"
ip link set "$veth" up
nsenter -t "$fpid" -n ip addr add "$gw/24" dev gw0
nsenter -t "$fpid" -n ip link set gw0 up
nsenter -t "$fpid" -n ip route add default dev gw0
fake_ready() { docker logs "$fake" 2>&1 | grep -q "Initialization Sequence Completed"; }
check2 "fake Gateway up" wait_for2 30 fake_ready || exit 1
ip route add default via "$gw" dev "$veth" metric 10

if [ "$dns" = resolvconf ] && [ "$distro" = arch ]; then
  printf '%s\n' "$rc_servers" | resolvconf -a "$rc_up.dhcp" || { echo "FAIL boot2: resolvconf -a $rc_up.dhcp"; rc=1; exit 1; }
  echo "boot2: fed $rc_up.dhcp to openresolv"
fi
cp /etc/resolv.conf /root/tk/resolv.conf.boot2-base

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
} >/root/tk/ovpn.toml
printf '%s\n%s\n' "$user_name" "$pass" >/root/tk/creds
chmod 0600 /root/tk/creds
check2 "profile add ovpn" tunnelkeeper profile add ovpn --file /root/tk/ovpn.toml || exit 1
check2 "connect ovpn" env TUNNELKEEPER_KEYCHAIN=off tunnelkeeper connect ovpn --no-save </root/tk/creds || exit 1

id=$(tunnelkeeper status --json | jq -r '.[] | select(.profile == "ovpn") | .id // empty')
st=$(tunnelkeeper status --json | jq -r '.[] | select(.profile == "ovpn") | .state // empty')
tun=$(ip -o link show | awk -F': ' '{ sub(/@.*/, "", $2); print $2 }' | grep -E '^tk[0-9]+$' | head -1)
check2 "tunnel state up ($st, tun=$tun)" test "$st" = up -a -n "$tun" || exit 1
if [ "$dns" = resolvconf ]; then
  check2 "resolv.conf contains 10.8.0.53" grep -q '^nameserver 10\.8\.0\.53$' /etc/resolv.conf || exit 1
  if command -v resolvconf >/dev/null && resolvconf --version 2>&1 | grep -q openresolv; then
    ns=$(awk '$1 == "nameserver" { print $2 }' /etc/resolv.conf)
    check2 "openresolv (-x) exclusive nameserver 10.8.0.53 ($ns)" test "$ns" = "10.8.0.53" || exit 1
  fi
elif [ "$dns" = file ]; then
  check2 "resolv.conf written by Daemon" grep -q "# tunnelkeeper: DNS of $tun" /etc/resolv.conf || exit 1
  ns=$(awk '$1 == "nameserver" { print $2 }' /etc/resolv.conf)
  check2 "file fallback nameserver 10.8.0.53 ($ns)" test "$ns" = "10.8.0.53" || exit 1
fi
check2 "disconnect ovpn" tunnelkeeper disconnect "$id" || exit 1
no_tun() { [ -z "$(tunnelkeeper status --json | jq -r '.[] | select(.profile == "ovpn") | .id // empty')" ]; }
check2 "tunnel removed" wait_for2 15 no_tun || exit 1
check2 "resolv.conf restored to Boot 2 baseline" cmp /etc/resolv.conf /root/tk/resolv.conf.boot2-base || exit 1
erofs_lines=$(journalctl -u "$unit" -b --no-pager -o cat | grep -Ei 'read-only file system|os error 30|EROFS' || true)
check2 "no EROFS in Boot 2 journal" test -z "$erofs_lines" || exit 1
echo "=== Boot 2 checks passed"
exit 0
BOOT2
  chmod 0755 /root/tk/reboot_boot2.sh
  cat >/etc/systemd/system/tk-pkg-reboot.service <<'SVC'
[Unit]
Description=Tunnelkeeper package VM Boot 2 check
After=network-online.target docker.service tunnelkeeper.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash /root/tk/reboot_boot2.sh

[Install]
WantedBy=multi-user.target
SVC
  systemctl enable docker.service tk-pkg-reboot.service || { echo "FAIL Boot 1 enable reboot service"; return 1; }
  touch /var/tmp/tk-rebooting
}
rc=0 runs_done=0 rc_servers= rc_up=
dns_setup || exit 1
while [ "$runs_done" -lt "$runs" ]; do
  echo "=== run $((runs_done + 1)) of $runs ($distro)"
  r=0
  start=$SECONDS
  if [ "$distro" = arch ]; then arch_install || r=$?; else ./ci/linux_package_test.sh "$pkgs" || r=$?; fi
  echo "=== run $((runs_done + 1)): exit $r in $((SECONDS - start))s"
  [ "$r" = 0 ] || rc=$r
  runs_done=$((runs_done + 1))
done
if [ "$distro" != arch ]; then
  if apt-get install -y -qq "$pkgs"/*.deb >/dev/null 2>&1; then sleep 1; sandbox || rc=1; else echo "FAIL install for the sandbox report"; rc=1; fi
  apt-get purge -y -qq tunnelkeeper tunnelkeeper-gui >/dev/null 2>&1
fi
dns_probe
if [ "$rc" = 0 ] && [ "$reboot" = 1 ]; then
  prepare_reboot || rc=1
fi
exit "$rc"
EOF

{
  printf '#cloud-config\npackage_update: true\npackages: [%s]\nruncmd:\n' "${packages// /, }"
  cat <<'EOF'
  - [mkdir, -p, /mnt/cidata, /root/tk]
  - [mount, -o, ro, -L, cidata, /mnt/cidata]
  - [cp, -r, /mnt/cidata/tk/., /root/tk/]
EOF
  if [ "$dns" = resolved ]; then
    printf '  - [systemctl, enable, --now, docker, systemd-resolved]\n'
  else
    printf '  - [systemctl, enable, --now, docker]\n'
  fi
  printf "  - [bash, -c, 'dmesg -n 1; : >/var/tmp/pkg.log; tail -f /var/tmp/pkg.log >/dev/ttyS0 2>/dev/null & cd /root/tk && bash run.sh %s %s %s %s %s >/var/tmp/pkg.log 2>&1; rc=\$?; if [ -f /var/tmp/tk-rebooting ]; then echo \"=== Boot 1 complete; rebooting for Boot 2 ===\" | tee -a /var/tmp/pkg.log >/dev/ttyS0; sync; systemctl reboot; else echo \"\$rc\" >/var/tmp/exit; tar -C /var/tmp -cf /dev/vdb pkg.log exit; sync; systemctl poweroff; fi']\n" "$distro" "$runs" "$dns" "${TK_PKG_VM_KEEP_RESOLVED:-0}" "${TK_PKG_VM_REBOOT:-0}"
} >"$work/seed/user-data"
printf 'instance-id: tk-pkg-%s-%s\nlocal-hostname: tk-pkg\n' "$distro" "$(date +%s)" >"$work/seed/meta-data"
iso=$work/seed.iso
if command -v xorriso >/dev/null; then
  xorriso -as mkisofs -quiet -o "$iso" -V cidata -J -r "$work/seed"
elif command -v genisoimage >/dev/null; then
  genisoimage -quiet -o "$iso" -V cidata -J -r "$work/seed"
else
  mkisofs -quiet -o "$iso" -V cidata -J -r "$work/seed"
fi

log "boot $distro (console: $work/console.log)"
qemu-system-x86_64 -name "tk-pkg-$distro" -enable-kvm -cpu host -m "${TK_PKG_VM_MEM:-6G}" -smp "${TK_PKG_VM_CPUS:-6}" \
  -nographic -serial "file:$work/console.log" -monitor none \
  -drive "file=$work/disk.qcow2,if=virtio" -drive "file=$work/out.img,format=raw,if=virtio" -drive "file=$iso,media=cdrom" \
  -netdev user,id=n0 -device virtio-net-pci,netdev=n0 &
qemu=$!
deadline=$((SECONDS + ${TK_PKG_VM_TIMEOUT:-3600}))
while kill -0 "$qemu" 2>/dev/null; do
  if [ "$SECONDS" -ge "$deadline" ]; then
    kill "$qemu"
    wait "$qemu" 2>/dev/null || true
    rm -f "$work/disk.qcow2" "$iso"
    tail -50 "$work/console.log" >&2
    die "VM still running after ${TK_PKG_VM_TIMEOUT:-3600}s: killed"
  fi
  sleep 5
done
wait "$qemu" || true
rm -f "$work/disk.qcow2" "$iso"

tar -C "$work" -xf "$work/out.img" 2>/dev/null || true
rm -f "$work/out.img"
[ -f "$work/exit" ] || { tail -50 "$work/console.log" >&2; die "the VM never ran the test"; }
cat "$work/pkg.log"
exit "$(cat "$work/exit")"
