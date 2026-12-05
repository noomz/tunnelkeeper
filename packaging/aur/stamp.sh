#!/usr/bin/env bash
# Stamps packaging/aur/PKGBUILD with a version and the sha256 of the release tarballs (SPEC §C.pkg, T35;
# T36 runs it on the release tarballs), then regenerates .SRCINFO when makepkg exists.
# Usage: packaging/aur/stamp.sh <version> <tunnelkeeper-<version>-linux-amd64.tar.gz> <tunnelkeeper-<version>-linux-arm64.tar.gz>
set -euo pipefail
dir=$(cd "$(dirname "$0")" && pwd)
version=${1:?usage: $0 <version> <amd64.tar.gz> <arm64.tar.gz>}
amd64=${2:?usage: $0 <version> <amd64.tar.gz> <arm64.tar.gz>}
arm64=${3:?usage: $0 <version> <amd64.tar.gz> <arm64.tar.gz>}
die() { echo "stamp.sh: $*" >&2; exit 1; }

sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

[ "$(basename "$amd64")" = "tunnelkeeper-$version-linux-amd64.tar.gz" ] || die "unexpected name $(basename "$amd64")"
[ "$(basename "$arm64")" = "tunnelkeeper-$version-linux-arm64.tar.gz" ] || die "unexpected name $(basename "$arm64")"
for pair in "amd64:$amd64" "arm64:$arm64"; do
  # sed reads the whole listing: head would close the pipe early and SIGPIPE tar (exit 141 under pipefail).
  root=$(tar -tzf "${pair#*:}" | sed -n '1s,/.*,,p')
  [ "$root" = "tunnelkeeper-$version-linux-${pair%%:*}" ] || die "${pair#*:}: root dir is '$root'"
done

s_common=$(sha "$dir/tunnelkeeper.sysusers")
s_amd64=$(sha "$amd64")
s_arm64=$(sha "$arm64")
pkgbuild=$dir/PKGBUILD
sed -i.bak \
  -e "s/^pkgver=.*/pkgver=$version/" \
  -e "s/^pkgrel=.*/pkgrel=1/" \
  -e "s/^sha256sums=.*/sha256sums=('$s_common')/" \
  -e "s/^sha256sums_x86_64=.*/sha256sums_x86_64=('$s_amd64')/" \
  -e "s/^sha256sums_aarch64=.*/sha256sums_aarch64=('$s_arm64')/" "$pkgbuild"
rm -f "$pkgbuild.bak"
if grep -q '^sha256sums.*UNSTAMPED' "$pkgbuild" || ! { grep -q "^pkgver=$version\$" "$pkgbuild" && grep -q "^sha256sums_x86_64=('$s_amd64')\$" "$pkgbuild" \
  && grep -q "^sha256sums_aarch64=('$s_arm64')\$" "$pkgbuild" && grep -q "^sha256sums=('$s_common')\$" "$pkgbuild"; }; then
  die "stamping failed"
fi
echo "stamp.sh: $pkgbuild = $version amd64 $s_amd64 arm64 $s_arm64"

if command -v makepkg >/dev/null 2>&1; then
  (cd "$dir" && makepkg --printsrcinfo >.SRCINFO)
  echo "stamp.sh: wrote $dir/.SRCINFO"
else
  echo "stamp.sh: makepkg not found; regenerate .SRCINFO on Arch: makepkg --printsrcinfo > .SRCINFO" >&2
fi
