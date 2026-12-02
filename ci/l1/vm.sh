#!/usr/bin/env bash
# Nightly L1 in a full VM (SPEC §C.test, I.ci): Debian 13 or Arch cloud image under KVM, because
# systemd-resolved and resolv.conf are not representative in containers. The host's prepared
# build (ci/l1/run.sh prepare) is shared read-only over 9p at the same absolute paths, so the
# VM runs the same binaries: cloud-init installs the L1 host deps, then runs
# ci/l1/run.sh test as root and powers off; this script returns its exit code.
#
#   ci/l1/run.sh prepare && ci/l1/vm.sh debian-13|arch
#
# Needs /dev/kvm, qemu-system-x86_64, qemu-img, and xorriso, genisoimage or mkisofs.
# Images: the distro's latest cloud image, checked against the distro's checksum file.
# Env: CARGO_TARGET_DIR (as for prepare), TK_L1_VM_DIR (work dir, on disk with 12 GiB free; not a
#      tmpfs), TK_L1_VM_MEM (default 8G).
set -euo pipefail

distro=${1:?usage: $0 debian-13|arch}
repo=$(cd "$(dirname "$0")/../.." && pwd)
target=${CARGO_TARGET_DIR:-$repo/target}
L1_DIR=$target/l1
log() { printf '== l1-vm: %s\n' "$*" >&2; }
die() { printf 'l1-vm: %s\n' "$*" >&2; exit 1; }

[ -f "$L1_DIR/env" ] || die "run ci/l1/run.sh prepare first"
[ -e /dev/kvm ] || die "no /dev/kvm"
[ "$(uname -m)" = x86_64 ] || die "x86_64 hosts only"
# shellcheck disable=SC1091
. "$L1_DIR/env"
bundle=$(cd "$TK_L1_ENGINES/../.." && pwd)
work=${TK_L1_VM_DIR:-$target/l1-vm/$distro}
mkdir -p "$work"
# The image overlay grows with the fakes' container images: a full disk (or a tmpfs /tmp) stalls
# the guest's disk I/O instead of failing.
avail_kb=$(df -Pk "$work" | awk 'NR == 2 {print $4}')
[ "$avail_kb" -ge $((12 * 1024 * 1024)) ] || die "$work needs 12 GiB free (has $((avail_kb / 1024 / 1024)) GiB); set TK_L1_VM_DIR to a roomier disk"
rm -rf "$work/out" "$work/seed"
mkdir -p "$work/out" "$work/seed"

case "$distro" in
  debian-13)
    base=https://cloud.debian.org/images/cloud/trixie/latest
    # generic, not genericcloud: the cloud kernel has no 9p.
    image=debian-13-generic-amd64.qcow2
    sums=$base/SHA512SUMS sum=sha512sum
    # docker-buildx: --build-context needs BuildKit. systemd-resolved: not installed by default.
    packages="docker.io docker-buildx systemd-resolved dbus iproute2 iputils-ping jq util-linux"
    ;;
  arch)
    base=https://geo.mirror.pkgbuild.com/images/latest
    image=Arch-Linux-x86_64-cloudimg.qcow2
    sums=$base/$image.SHA256 sum=sha256sum
    packages="docker docker-buildx dbus iproute2 iputils jq util-linux"
    ;;
  *) die "unknown distro $distro (debian-13, arch)" ;;
esac

if [ ! -f "$work/$image" ]; then
  log "fetch $image"
  curl -fsSL --retry 3 -o "$work/$image.part" "$base/$image"
  curl -fsSL --retry 3 -o "$work/sums" "$sums"
  want=$(grep -E "[ *]$image\$" "$work/sums" | cut -d' ' -f1)
  [ -n "$want" ] || die "$image not in $sums"
  [ "$($sum "$work/$image.part" | cut -d' ' -f1)" = "$want" ] || die "$image checksum mismatch"
  mv "$work/$image.part" "$work/$image"
fi
rm -f "$work/disk.qcow2"
qemu-img create -q -f qcow2 -b "$work/$image" -F qcow2 "$work/disk.qcow2" 40G

# Shares: tag -> host path, mounted at the same path in the VM (out is the only writable one).
shares=("repo:$repo" "target:$target" "bundle:$bundle" "out:$work/out")
mounts=""
virtfs=()
for s in "${shares[@]}"; do
  tag=${s%%:*}
  path=${s#*:}
  ro=",readonly=on"
  [ "$tag" = out ] && ro=""
  virtfs+=(-virtfs "local,path=$path,mount_tag=$tag,security_model=none$ro")
  mounts+="  - [mkdir, -p, '$path']
  - [mount, -t, 9p, -o, 'trans=virtio,version=9p2000.L,msize=262144', $tag, '$path']
"
done

cat > "$work/seed/user-data" <<EOF
#cloud-config
package_update: true
packages: [${packages// /, }]
runcmd:
$mounts  - [systemctl, enable, --now, docker, systemd-resolved]
  # Logs stay on the VM's disk while the suite runs (9p is the read path only) and go to out/
  # at the end; a heartbeat with the busiest processes goes to the serial console every 30 s,
  # so a hang shows from the host in console.log.
  - [bash, -c, 'while sleep 30; do { date; ps -eo pid,etime,args --sort=-etime | grep -E "tunnelkeeper|deps/|docker exec" | head -8; } > /dev/ttyS0; done &']
  - [bash, -c, 'cd "$repo" && CARGO_TARGET_DIR="$target" ci/l1/run.sh test > /var/tmp/l1.log 2>&1; echo \$? > /var/tmp/l1.exit; cp /var/tmp/l1.log "$work/out/l1.log"; cp /var/tmp/l1.exit "$work/out/exit"']
  - [systemctl, poweroff]
EOF
printf 'instance-id: tk-l1-%s\nlocal-hostname: tk-l1\n' "$distro" > "$work/seed/meta-data"
iso=$work/seed.iso
if command -v xorriso >/dev/null; then
  xorriso -as mkisofs -quiet -o "$iso" -V cidata -J -r "$work/seed"
elif command -v genisoimage >/dev/null; then
  genisoimage -quiet -o "$iso" -V cidata -J -r "$work/seed"
else
  mkisofs -quiet -o "$iso" -V cidata -J -r "$work/seed"
fi

log "boot $distro (console: $work/console.log)"
qemu-system-x86_64 -enable-kvm -cpu host -m "${TK_L1_VM_MEM:-8G}" -smp "$(nproc)" \
  -nographic -serial "file:$work/console.log" -monitor none \
  -drive "file=$work/disk.qcow2,if=virtio" -drive "file=$iso,media=cdrom" \
  -netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
  "${virtfs[@]}"

[ -f "$work/out/l1.log" ] && cat "$work/out/l1.log"
[ -f "$work/out/exit" ] || { tail -50 "$work/console.log" >&2; die "the VM never ran the suite"; }
exit "$(cat "$work/out/exit")"
