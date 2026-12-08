#!/usr/bin/env bash
# Linux release packaging (SPEC §C.pkg, T35): from one staged tree, the split .debs tunnelkeeper
# (Daemon + CLI + Engines in /usr/libexec/tunnelkeeper, unit, tmpfiles.d, NM conf; no GUI libs) and
# tunnelkeeper-gui, plus the release tarball (AUR tunnelkeeper-bin source). Run as a user on
# Debian/Ubuntu of the target arch (native builds only). Never rebuilds, strips or touches Engines:
# they come from the named bundle release engines-<hash> (§C.pkg), checked against the sha256 pinned
# in packaging/engines.sha256 and its SHA256SUMS, and their hashes are embedded in the Daemon (V12).
#
#   packaging/linux/build.sh <amd64|arm64>
#
# Env:
#   TK_ENGINES_CACHE   Engine bundle cache (default ~/.cache/tunnelkeeper-engines): the release
#                      tarball, checked against packaging/engines.sha256 on every run.
#   TK_ENGINES         unpacked Engine bundle dir (holds SHA256SUMS, bin/linux-<arch>/,
#                      THIRD-PARTY-LICENSES.engines) instead of the pinned release bundle: dev
#                      builds only, needs TK_DEV_ENGINES=1; the last line then says NOT FOR RELEASE.
#   TK_DEV_ENGINES=1   dev build: deb Version <v>~dev (file names follow), tarball and its root dir
#                      tunnelkeeper-<v>-linux-<arch>-dev (packaging/aur/stamp.sh refuses that name).
#   TK_OUT             output dir (default target/release/linux).
#   TK_MAINTAINER      deb Maintainer field (default below; noreply address).
#   SOURCE_DATE_EPOCH  tarball mtimes + changelog date (default: last commit time); dpkg-deb uses it too.
#   CARGO_TARGET_DIR   as cargo (nothing here reads paths inside the repo's target/).
# Needs: cargo, dpkg-deb, dpkg-shlibdeps, lintian, desktop-file-validate, ci/tauri_linux_deps.sh packages.
# Output: $TK_OUT/tunnelkeeper-<v>-linux-<arch>/ (staged tree), tunnelkeeper_<v>_<arch>.deb,
#         tunnelkeeper-gui_<v>_<arch>.deb, tunnelkeeper-<v>-linux-<arch>.tar.gz
set -euo pipefail
umask 022
repo=$(cd "$(dirname "$0")/../.." && pwd)
log() { printf '== package: %s\n' "$*" >&2; }
die() { printf 'package: FAIL. %s\n' "$*" >&2; exit 1; }

arch=${1:-}
case $arch in
  amd64) machine=x86_64 platform=linux-x64 ;;
  arm64) machine=aarch64 platform=linux-arm64 ;;
  *) die "usage: $0 <amd64|arm64>" ;;
esac
[ "$(uname -s)-$(uname -m)" = "Linux-$machine" ] || die "$arch builds natively only (host: $(uname -s)-$(uname -m))"
[ "$(dpkg --print-architecture)" = "$arch" ] || die "dpkg architecture is not $arch"

out=${TK_OUT:-$repo/target/release/linux}
target=${CARGO_TARGET_DIR:-$repo/target}/release
maintainer=${TK_MAINTAINER:-noomz <noomz@users.noreply.github.com>}
homepage=https://github.com/noomz/tunnelkeeper
engines_names=(openvpn openconnect charon)
version=$(awk -F'"' '/^\[/ { s = ($0 == "[workspace.package]") } s && /^version *=/ { print $2; exit }' "$repo/Cargo.toml")
[ -n "$version" ] || die "no [workspace.package] version in Cargo.toml"
# Dev builds must not look like releases: '~dev' sorts before the release in dpkg, '-dev' ends the tarball.
pkg_version=$version dev=
if [ "${TK_DEV_ENGINES:-}" = 1 ]; then pkg_version=$version~dev dev=-dev; fi
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$repo" log -1 --format=%ct)}

# shellcheck source=packaging/engines-fetch.sh
. "$repo/packaging/engines-fetch.sh"
# Release bundle engines-<hash>, tarball pinned in packaging/engines.sha256 (engines-fetch.sh), then
# the bundle's own SHA256SUMS (again here: a TK_ENGINES dir gets that check too).
engines() {
  local dir
  dir=$(engines_bundle "$repo/packaging/engines.sha256") || exit 1 # no errexit inside $(engines)
  (cd "$dir" && sha256sum --quiet -c SHA256SUMS) >&2 || die "$dir SHA256SUMS"
  echo "$dir"
}

# Packages binaries need: dpkg-shlibdeps over their NEEDED libraries.
shlibdeps() { # <pkg> <binary>...
  local d pkg=$1
  shift
  d=$(mktemp -d)
  mkdir "$d/debian"
  printf 'Source: tunnelkeeper\n\nPackage: %s\nArchitecture: any\n' "$pkg" > "$d/debian/control"
  (cd "$d" && dpkg-shlibdeps -O "${@/#/-e}") | sed -n 's/^shlibs:Depends=//p'
  rm -rf "$d"
}

# The package owning a library file (usrmerge: dpkg may know the /usr or the / path).
owner() {
  local p=$1
  dpkg -S "$p" 2>/dev/null || dpkg -S "/usr$p" 2>/dev/null || dpkg -S "${p#/usr}" 2>/dev/null \
    || die "no package owns $p"
}

# Cross-check a Depends value against the real linkage: the packages owning the NEEDED libraries
# (resolved by ldd) are exactly the packages dpkg-shlibdeps named. Loops run in this shell (no
# pipe or command substitution around them) so a die stops the script with its own message.
linkage_check() { # <depends> <binary>...
  local deps=$1 bin so path o want="" got
  shift
  for bin in "$@"; do
    while IFS= read -r so; do
      path=$(ldd "$bin" | awk -v s="$so" '$1 == s && $3 ~ /^\// { print $3; exit }')
      [ -n "$path" ] || path=$(ldd "$bin" | awk -v s="$so" '$1 ~ "/" s "$" { print $1; exit }')
      [ -n "$path" ] || die "ldd does not resolve $so for $bin"
      o=$(owner "$(readlink -f "$path")") || exit 1
      o=${o%%$'\n'*}
      want+="${o%%:*}"$'\n'
    done < <(readelf -d "$bin" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
  done
  want=$(printf '%s' "$want" | LC_ALL=C sort -u)
  got=$(printf '%s\n' "$deps" | tr ',' '\n' | awk '{ print $1 }' | LC_ALL=C sort -u)
  [ "$want" = "$got" ] || die "Depends ($got) differ from the ldd linkage ($want) of $*"
}

# Licences (Cargo.toml: MIT OR Apache-2.0): both texts ship; debian/copyright names the same holder and
# carries the MIT text verbatim.
for f in LICENSE-MIT LICENSE-APACHE; do [ -s "$repo/$f" ] || die "no $f in $repo"; done
holder=$(sed -n 's/^Copyright (c) //p' "$repo/LICENSE-MIT")
grep -qxF "Copyright: ${holder:-?}" "$repo/packaging/linux/debian/copyright" \
  || die "packaging/linux/debian/copyright: no 'Copyright: $holder' (LICENSE-MIT)"
[ "$(awk '/^License: MIT$/ { s = 1; next } s && /^$/ { exit } s { sub(/^ /, ""); if ($0 == ".") $0 = ""; print }' \
    "$repo/packaging/linux/debian/copyright")" = "$(sed -n '/^Permission is hereby granted/,$p' "$repo/LICENSE-MIT")" ] \
  || die "packaging/linux/debian/copyright: the MIT text differs from LICENSE-MIT"

eng=$(engines)
for n in "${engines_names[@]}"; do [ -f "$eng/bin/$platform/$n" ] || die "no Engine $eng/bin/$platform/$n"; done
[ -f "$eng/THIRD-PARTY-LICENSES.engines" ] || die "no THIRD-PARTY-LICENSES.engines in $eng"

# The Daemon embeds the bundle's hashes (launcher.rs EMBEDDED_SHA256: name:hex,…).
sums=$(for n in "${engines_names[@]}"; do
    h=$(awk -v f="bin/$platform/$n" '$2 == f { print $1 }' "$eng/SHA256SUMS")
    [ "${#h}" = 64 ] || die "no SHA256SUMS line for bin/$platform/$n"
    printf '%s:%s,' "$n" "$h"
  done)
export TUNNELKEEPER_ENGINE_SHA256=${sums%,}

log "build $pkg_version $arch (Engines $TUNNELKEEPER_ENGINE_SHA256)"
cargo build --release --locked --manifest-path "$repo/Cargo.toml" -p tunnelkeeper
# custom-protocol: serve the frontend (tauri.conf.json frontendDist, static files) from the binary.
cargo build --release --locked --manifest-path "$repo/Cargo.toml" -p tunnelkeeper-gui --features tauri/custom-protocol

name=tunnelkeeper-$version-linux-$arch$dev
stage=$out/$name
work=$out/.work
deb_cli=$out/tunnelkeeper_${pkg_version}_$arch.deb
deb_gui=$out/tunnelkeeper-gui_${pkg_version}_$arch.deb
tarball=$out/$name.tar.gz
rm -rf "$stage" "$work" "$deb_cli" "$deb_gui" "$tarball"
mkdir -p "$out"

log "stage $stage"
d() { install -d -m 0755 "$stage/$1"; }
d usr/bin; d usr/libexec/tunnelkeeper; d usr/lib/systemd/system; d usr/lib/tmpfiles.d; d usr/lib/NetworkManager/conf.d
d usr/share/applications; d etc/xdg/autostart; d usr/share/licenses/tunnelkeeper
install -m 0755 "$target/tunnelkeeper" "$target/tunnelkeeper-gui" "$stage/usr/bin/"
# Our binaries only; Engines stay byte for byte as hashed.
strip --strip-unneeded --remove-section=.comment "$stage/usr/bin/tunnelkeeper" "$stage/usr/bin/tunnelkeeper-gui"
for n in "${engines_names[@]}"; do install -m 0755 "$eng/bin/$platform/$n" "$stage/usr/libexec/tunnelkeeper/$n"; done
install -m 0644 "$repo/packaging/linux/tunnelkeeper.service" "$stage/usr/lib/systemd/system/"
install -m 0644 "$repo/packaging/linux/tunnelkeeper.tmpfiles" "$stage/usr/lib/tmpfiles.d/tunnelkeeper.conf"
install -m 0644 "$repo/crates/tunnelkeeper-platform/linux/90-tunnelkeeper-unmanaged.conf" "$stage/usr/lib/NetworkManager/conf.d/"
install -m 0644 "$repo/packaging/linux/tunnelkeeper-gui.desktop" "$stage/usr/share/applications/"
install -m 0644 "$repo/packaging/linux/tunnelkeeper-gui-autostart.desktop" "$stage/etc/xdg/autostart/tunnelkeeper-gui.desktop"
for f in "$repo"/crates/tunnelkeeper-gui/icons/*.png; do # by real pixel size, not file name
  read -r w h < <(od -An -tu1 -j16 -N8 "$f" | awk '{ print $3 * 256 + $4, $7 * 256 + $8 }')
  [ "$w" = "$h" ] || die "$f is not square"
  d "usr/share/icons/hicolor/${w}x$h/apps"
  install -m 0644 "$f" "$stage/usr/share/icons/hicolor/${w}x$h/apps/tunnelkeeper-gui.png"
done
install -m 0644 "$repo/LICENSE-MIT" "$repo/LICENSE-APACHE" "$stage/usr/share/licenses/tunnelkeeper/"
install -m 0644 "$eng/THIRD-PARTY-LICENSES.engines" "$stage/usr/share/licenses/tunnelkeeper/"
for f in "$stage"/usr/share/applications/*.desktop "$stage"/etc/xdg/autostart/*.desktop; do
  desktop-file-validate "$f" || die "$f"
done

log "checks"
"$repo/ci/binary_link_check.sh" "$target/tunnelkeeper" # as pr.yml l0
grep -qaF -- "$TUNNELKEEPER_ENGINE_SHA256" "$stage/usr/bin/tunnelkeeper" \
  || die "Engine hashes not embedded in usr/bin/tunnelkeeper"
for n in "${engines_names[@]}"; do
  f=$stage/usr/libexec/tunnelkeeper/$n
  want=$(printf '%s\n' "$TUNNELKEEPER_ENGINE_SHA256" | tr ',' '\n' | sed -n "s/^$n://p")
  [ "$(sha256sum < "$f" | cut -d' ' -f1)" = "$want" ] || die "$n: sha256 differs from the embedded one"
done

log "debs"
cli_files=(usr/bin/tunnelkeeper usr/libexec usr/lib/systemd usr/lib/tmpfiles.d usr/lib/NetworkManager usr/share/licenses)
gui_files=(usr/bin/tunnelkeeper-gui usr/share/applications etc/xdg usr/share/icons)
date_r=$(date -u -R -d "@$epoch")

root() { # <pkg> <paths>… → package root with its files, copyright, changelog, lintian overrides
  local pkg=$1 r=$work/$1
  shift
  install -d -m 0755 "$r/DEBIAN" "$r/usr/share/doc/$pkg" "$r/usr/share/lintian/overrides"
  (cd "$stage" && cp -a --parents "$@" "$r/")
  sed "s/engines-<hash>/${eng##*/}/" "$repo/packaging/linux/debian/copyright" > "$r/usr/share/doc/$pkg/copyright"
  chmod 0644 "$r/usr/share/doc/$pkg/copyright"
  # Native package (Version = Cargo.toml version, no Debian revision): changelog.gz, not changelog.Debian.gz.
  printf '%s (%s) unstable; urgency=medium\n\n  * Release %s.\n\n -- %s  %s\n' \
    "$pkg" "$pkg_version" "$pkg_version" "$maintainer" "$date_r" | gzip -9n > "$r/usr/share/doc/$pkg/changelog.gz"
  chmod 0644 "$r/usr/share/doc/$pkg/changelog.gz"
  install -m 0644 "$repo/packaging/linux/debian/$pkg.lintian-overrides" "$r/usr/share/lintian/overrides/$pkg"
}

control() { # <pkg> <depends> <recommends> <description…>
  local pkg=$1 deps=$2 recs=$3 r=$work/$1
  shift 3
  {
    printf 'Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: %s\n' "$pkg" "$pkg_version" "$arch" "$maintainer"
    printf 'Installed-Size: %s\nDepends: %s\n' "$(du -sk --apparent-size --exclude=DEBIAN "$r" | cut -f1)" "$deps"
    [ -z "$recs" ] || printf 'Recommends: %s\n' "$recs"
    printf 'Section: net\nPriority: optional\nHomepage: %s\nDescription: %s\n' "$homepage" "$1"
    shift
    printf ' %s\n' "$@"
  } > "$r/DEBIAN/control"
}

root tunnelkeeper "${cli_files[@]}"
for s in postinst prerm postrm; do
  install -m 0755 "$repo/packaging/linux/debian/tunnelkeeper.$s" "$work/tunnelkeeper/DEBIAN/$s"
done
# Engines: their dependencies are static, glibc is not.
cli_bins=("$stage/usr/bin/tunnelkeeper" "$stage"/usr/libexec/tunnelkeeper/*)
cli_deps=$(shlibdeps tunnelkeeper "${cli_bins[@]}")
linkage_check "$cli_deps" "${cli_bins[@]}"
# postinst creates the socket group with addgroup (adduser) or groupadd (passwd); not linkage, so after the check.
control tunnelkeeper "$cli_deps, adduser | passwd" "" "VPN tunnel manager: Daemon, CLI and bundled Engines" \
  "Tunnelkeeper runs OpenVPN, OpenConnect (GlobalProtect, AnyConnect) and IPsec" \
  "tunnels from one root Daemon (systemd unit) and a CLI. The OpenVPN," \
  "OpenConnect and strongSwan charon Engines ship in /usr/libexec/tunnelkeeper" \
  "and are checked against the sha256 built into the Daemon before every start."

root tunnelkeeper-gui "${gui_files[@]}"
printf '/etc/xdg/autostart/tunnelkeeper-gui.desktop\n' > "$work/tunnelkeeper-gui/DEBIAN/conffiles"
gui_deps=$(shlibdeps tunnelkeeper-gui "$stage/usr/bin/tunnelkeeper-gui")
linkage_check "$gui_deps" "$stage/usr/bin/tunnelkeeper-gui"
# The tray loads libayatana-appindicator3 at run time (libappindicator-sys, dlopen): not NEEDED, so
# dpkg-shlibdeps and ldd cannot see it.
so=libayatana-appindicator3.so.1
grep -qaF "$so" "$stage/usr/bin/tunnelkeeper-gui" || die "tunnelkeeper-gui no longer names $so: recheck the tray Depends"
tray=$(owner "$(ldconfig -p | awk -v s="$so" '$1 == s { print $NF; exit }')" | head -1 | cut -d: -f1)
# "Website" in the About window runs /usr/bin/xdg-open; without it the window shows the address (T51).
control tunnelkeeper-gui "tunnelkeeper (= $pkg_version), $gui_deps, $tray" xdg-utils "VPN tunnel manager: tray GUI" \
  "Per-user tray app for the Tunnelkeeper Daemon: connect and disconnect tunnels," \
  "answer prompts and complete SAML logins (GlobalProtect callback links). Starts" \
  "at login through /etc/xdg/autostart."

# Every staged file in exactly one package.
pkg_files=$(for p in tunnelkeeper tunnelkeeper-gui; do
    (cd "$work/$p" && find . -path ./DEBIAN -prune -o -path ./usr/share/doc -prune \
      -o -path ./usr/share/lintian -prune -o ! -type d -print)
  done | LC_ALL=C sort)
[ "$pkg_files" = "$(cd "$stage" && find . ! -type d | LC_ALL=C sort)" ] \
  || die "staged files and package files differ (missing or in both)"

for p in tunnelkeeper tunnelkeeper-gui; do
  (cd "$work/$p" && find . -path ./DEBIAN -prune -o -type f -print | sed 's|^\./||' | LC_ALL=C sort \
    | xargs -d '\n' md5sum) > "$work/$p/DEBIAN/md5sums"
  chmod 0644 "$work/$p/DEBIAN/md5sums"
done

export SOURCE_DATE_EPOCH=$epoch
dpkg-deb --root-owner-group -Zxz --build "$work/tunnelkeeper" "$deb_cli" >&2
dpkg-deb --root-owner-group -Zxz --build "$work/tunnelkeeper-gui" "$deb_gui" >&2

# V12 on the package: Engines root/root 0755, no group/other-writable dir up to /usr/libexec/tunnelkeeper.
dpkg-deb -c "$deb_cli" | awk -v names="${engines_names[*]}" '
  BEGIN { split(names, n, " "); for (i in n) want["./usr/libexec/tunnelkeeper/" n[i]] = 1
          dirs["./"]; dirs["./usr/"]; dirs["./usr/libexec/"]; dirs["./usr/libexec/tunnelkeeper/"] }
  $6 in want { if ($1 != "-rwxr-xr-x" || $2 != "root/root") { print "bad Engine: " $0; bad = 1 } delete want[$6] }
  $6 in dirs { if (substr($1, 6, 1) == "w" || substr($1, 9, 1) == "w" || $2 != "root/root") { print "bad dir: " $0; bad = 1 } delete dirs[$6] }
  END { for (f in want) { print "missing " f; bad = 1 } for (f in dirs) { print "missing " f; bad = 1 } exit bad }
' >&2 || die "$deb_cli: Engine owner/mode or path permissions (V12)"

log "lintian"
lintian --fail-on error,warning --info "$deb_cli" "$deb_gui" >&2 || die lintian

log "tarball"
tar -C "$out" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" -cf - "$name" \
  | gzip -9n > "$tarball"

rm -rf "$work"
if [ -n "${TK_ENGINES:-}" ]; then
  echo "package: ok in ${SECONDS}s: $deb_cli $deb_gui $tarball; Engines from TK_ENGINES, unpinned: NOT FOR RELEASE"
else
  echo "package: ok in ${SECONDS}s: $deb_cli $deb_gui $tarball"
fi
