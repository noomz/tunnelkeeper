#!/usr/bin/env bash
# Build the bundled Engines (openvpn, openconnect, charon) and their static deps for this host
# (SPEC §C.engine, §C.pkg). Every source comes from engines.lock: sha256 always, gpgv against
# engines/keys/<name>.gpg when the row has a signature.
# Usage: engines/build.sh <outdir>
# Env: ENGINES_CACHE (downloads, default engines/.cache), ENGINES_WORK (build tree, default
#      engines/.work), JOBS, SOURCE_DATE_EPOCH.
# <outdir>: bin/<platform>/{openvpn,openconnect,charon}, sources/, patches/, scripts/,
#           THIRD-PARTY-LICENSES.engines. engines/assemble.sh merges platforms.
# Linux: run in a clean ubuntu:24.04 with engines/deps-ubuntu.sh (no -dev libs installed).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: $0 <outdir>}
cache=${ENGINES_CACHE:-$here/.cache}
work=${ENGINES_WORK:-$here/.work}
lock=$here/engines.lock

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) os=macos arch=arm64 ;;
  Linux-x86_64) os=linux arch=x64 ;;
  Linux-aarch64) os=linux arch=arm64 ;;
  *) echo "build.sh: unsupported host $(uname -s)-$(uname -m)" >&2; exit 2 ;;
esac
platform=$os-$arch
jobs=${JOBS:-$(getconf _NPROCESSORS_ONLN)}

# Fixed install paths baked into the binaries: never a build-machine path (root Engines must not
# search a directory another user could create). Staged with DESTDIR.
engine_prefix=/usr/libexec/tunnelkeeper
engine_sysconf=/etc/tunnelkeeper

log() { printf '== %s\n' "$*" >&2; }
die() { printf 'build.sh: %s\n' "$*" >&2; exit 1; }
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

# Lock rows without comments: name version os url sha256 sig licence-files spdx...
rows() { sed -e 's/#.*//' -e '/^[[:space:]]*$/d' "$lock"; }

fetch() { # name version url sha sig
  local name=$1 version=$2 url=$3 sha=$4 sig=$5 file
  file=$cache/${url##*/}
  if [ ! -f "$file" ]; then
    log "fetch $name $version"
    curl -fsSL --retry 3 -o "$file.part" "$url"
    mv "$file.part" "$file"
  fi
  if [ "$(sha256 "$file" | awk '{print $1}')" != "$sha" ]; then
    rm -f "$file"
    die "$name $version: sha256 mismatch (file removed)"
  fi
  if [ "$sig" != - ]; then
    [ -f "$file$sig" ] || curl -fsSL --retry 3 -o "$file$sig" "$url$sig"
    gpgv --keyring "$here/keys/$name.gpg" "$file$sig" "$file" 2>&1 | sed 's/^/  /' >&2 \
      || die "$name $version: signature check failed"
  fi
}

src_dir() { echo "$work/src/$1-$2"; }

unpack() { # name version url
  local name=$1 version=$2 url=$3 dir p
  dir=$(src_dir "$name" "$version")
  rm -rf "$dir"
  tar -xf "$cache/${url##*/}" -C "$work/src"
  [ -d "$dir" ] || die "$name: tarball does not unpack to $dir"
  for p in "$here/patches/$name"/*.patch; do
    [ -e "$p" ] || continue
    log "patch $name: ${p##*/}"
    patch -d "$dir" -p1 --forward < "$p"
  done
}

mkdir -p "$out" "$cache" "$work/src"
out=$(cd "$out" && pwd)
deps=$work/deps
stage=$work/stage
rm -rf "${deps:?}" "${stage:?}" "${out:?}/bin/$platform"
mkdir -p "$deps/lib/pkgconfig" "$deps/include" "$stage" "$out/bin/$platform"

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
  SOURCE_DATE_EPOCH=$(git -C "$here" -c safe.directory='*' log -1 --format=%ct -- . 2>/dev/null || true)
fi
[ -n "${SOURCE_DATE_EPOCH:-}" ] && export SOURCE_DATE_EPOCH

# Fetch + verify every source (also the other OS's): sources/ and the licence fragment stay
# identical across platforms, so assemble.sh can merge them.
while read -r name version _os url sha sig _rest; do
  fetch "$name" "$version" "$url" "$sha" "$sig"
done < <(rows)

ver() { rows | awk -v n="$1" '$1 == n {print $2}'; }
url_of() { rows | awk -v n="$1" '$1 == n {print $4}'; }
prep() { unpack "$1" "$(ver "$1")" "$(url_of "$1")"; cd "$(src_dir "$1" "$(ver "$1")")"; }

# Deps: static only, into $deps. pkg-config sees $deps only (no Homebrew/system .pc leak).
export PKG_CONFIG_LIBDIR=$deps/lib/pkgconfig
unset PKG_CONFIG_PATH
export PKG_CONFIG="pkg-config --static"
export CPPFLAGS="-I$deps/include"
export LDFLAGS="-L$deps/lib"
export CFLAGS="-O2"
if [ "$os" = macos ]; then
  export MACOSX_DEPLOYMENT_TARGET=26.0
fi
autoconf_static=(--prefix="$deps" --disable-shared --enable-static)
drop_la() { find "$deps/lib" -name '*.la' -delete; }

log "zlib"
prep zlib
./configure --static --prefix="$deps"
make -j"$jobs" && make install

log "openssl"
prep openssl
# Legacy provider stays built in (no-module): eap-mschapv2 needs MD4 + DES.
# OpenSSL uses no $deps libs and embeds CPPFLAGS/LDFLAGS in crypto/buildinf.h (V54).
(
  unset CPPFLAGS LDFLAGS
  ./Configure --prefix="$engine_prefix/openssl" --libdir=lib \
    --openssldir="$engine_sysconf/openssl" \
    no-shared no-module no-tests no-docs no-apps
  make -j"$jobs"
  make install_sw DESTDIR="$work/openssl-root"
)
cp -R "$work/openssl-root$engine_prefix/openssl/include/." "$deps/include/"
cp -R "$work/openssl-root$engine_prefix/openssl/lib/." "$deps/lib/"
for pc in "$deps"/lib/pkgconfig/{openssl,libssl,libcrypto}.pc; do
  sed -i.orig -e "s|^prefix=.*|prefix=$deps|" "$pc" && rm "$pc.orig"
done

log "lz4"
prep lz4
make -C lib -j"$jobs" BUILD_SHARED=no PREFIX="$deps" install

log "lzo"
prep lzo
./configure "${autoconf_static[@]}"
make -j"$jobs" && make install

log "libxml2"
prep libxml2
./configure "${autoconf_static[@]}" --without-python --without-iconv --without-icu \
  --without-lzma --without-zlib --without-readline --without-modules --without-http \
  --without-catalog --without-debug --without-docs
make -j"$jobs" && make install

if [ "$os" = linux ]; then
  log "libcap-ng"
  prep libcap-ng
  touch NEWS
  autoreconf -fi
  ./configure "${autoconf_static[@]}" --without-python --without-python3
  make -j"$jobs" && make install
fi
drop_la

log "openvpn"
prep openvpn
./configure --prefix="$engine_prefix/openvpn" --sysconfdir="$engine_sysconf" \
  --disable-dco --disable-plugins --disable-plugin-auth-pam --disable-plugin-down-root \
  --disable-pkcs11 --disable-unit-tests --enable-lz4 --enable-lzo
make -j"$jobs"
make install DESTDIR="$stage/openvpn"

log "openconnect"
prep openconnect
./configure --prefix="$engine_prefix/openconnect" --sysconfdir="$engine_sysconf" \
  --without-gnutls --disable-shared --enable-static --disable-nls --disable-docs \
  --without-lz4 --without-libproxy --without-stoken --without-libpskc --without-libpcsclite \
  --without-gssapi --without-java \
  --with-vpnc-script="$engine_prefix/no-vpnc-script"
make -j"$jobs"
make install DESTDIR="$stage/openconnect"

log "strongswan"
prep strongswan
if [ "$os" = macos ]; then
  kernel=(--enable-kernel-pfkey --enable-kernel-pfroute)
else
  kernel=(--enable-kernel-netlink)
fi
./configure --prefix="$engine_prefix/strongswan" --sysconfdir="$engine_sysconf/strongswan" \
  --with-piddir=/var/run/tunnelkeeper \
  --disable-defaults --enable-charon --enable-monolithic --enable-static --disable-shared \
  --disable-swanctl --disable-pki --disable-scripts \
  --enable-ikev1 --enable-ikev2 --enable-openssl --enable-nonce --enable-random --enable-vici \
  --enable-socket-default --enable-xauth-generic --enable-unity --enable-eap-identity \
  --enable-eap-mschapv2 "${kernel[@]}"
make -j"$jobs"
make install DESTDIR="$stage/strongswan"

log "stage $platform"
install_engine() { # name path-in-stage
  local bin=$stage/$1$engine_prefix/$1/$2
  [ -f "$bin" ] || die "$1: $bin not built"
  cp "$bin" "$out/bin/$platform/${2##*/}"
  strip "$out/bin/$platform/${2##*/}"
}
install_engine openvpn sbin/openvpn
install_engine openconnect sbin/openconnect
install_engine strongswan libexec/ipsec/charon

rm -rf "$out/sources" "$out/patches" "$out/scripts"
mkdir -p "$out/sources" "$out/scripts"
fragment=$out/THIRD-PARTY-LICENSES.engines
{
  echo "Third-party licences: tunnelkeeper bundled Engines and their static dependencies."
  echo "Engines run as separate programs (mere aggregation). Sources: sources/ in this bundle."
} > "$fragment"
while read -r name version _os url _sha sig files spdx; do
  file=$cache/${url##*/}
  cp "$file" "$out/sources/"
  [ "$sig" = - ] || cp "$file$sig" "$out/sources/"
  {
    printf '\n================================================================\n'
    printf '%s %s\nLicence: %s\nSource: %s\n' "$name" "$version" "$spdx" "$url"
    for f in ${files//,/ }; do
      printf -- '\n---- %s/%s\n\n' "$name-$version" "$f"
      tar -xOf "$file" "$name-$version/$f"
    done
  } >> "$fragment"
done < <(rows)
cp "$here"/{engines.lock,build.sh,check.sh,hash.sh,assemble.sh,deps-ubuntu.sh} "$out/scripts/"
cp -R "$here/keys" "$out/scripts/keys"
[ -d "$here/patches" ] && cp -R "$here/patches" "$out/patches"
log "done: $out/bin/$platform"
