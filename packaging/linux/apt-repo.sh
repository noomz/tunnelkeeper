#!/usr/bin/env bash
# Builds / updates the static signed apt repo tree (SPEC §C.pkg Linux, T35).
# Usage: TK_APT_KEY=<fingerprint> packaging/linux/apt-repo.sh <out-dir> <deb>...
#
# Env:  TK_APT_KEY  required, the signing key's full primary fingerprint (40 hex digits; a key id or
#                   user id could match several keys); must already be in the keyring (GNUPGHOME
#                   honoured). The public keyring holds exactly that primary key with its subkeys (a
#                   signing subkey signs; 'gpg --export <fpr>!' would drop it). This script never creates
#                   or exports a private key.
#       TK_APT_URL  URL users put in sources (default https://noomz.github.io/tunnelkeeper/apt;
#                   DEFAULT, NOT YET PUBLISHED)
#
# Layout: pool/main/<first letter>/<pkg>/*.deb, dists/stable/main/binary-{amd64,arm64}/Packages{,.gz,.xz},
# dists/stable/{Release,InRelease,Release.gpg}, tunnelkeeper-archive-keyring.{asc,gpg}.
# Adding to an existing tree keeps older .debs: pool is re-scanned (dpkg-scanpackages -m lists every version).
# Publishing (packaging/linux/publish.sh): first seed <out-dir>/pool from the published gh-pages apt/pool,
# then run this script, so the index lists every published .deb; publish.sh refuses a tree that drops one.
# Acquire-By-Hash is not set: gh-pages deploys atomically, and by-hash would grow the tree with every run.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
suite=stable
archs="amd64 arm64"

die() { echo "apt-repo.sh: $*" >&2; exit 1; }

[ $# -ge 2 ] || die "usage: TK_APT_KEY=<key> $0 <out-dir> <deb>..."
out=$1
shift
: "${TK_APT_KEY:?TK_APT_KEY must be the signing key fingerprint}"
[[ $TK_APT_KEY =~ ^[0-9A-Fa-f]{40}$ ]] || die "TK_APT_KEY must be a 40-hex-digit fingerprint, not '$TK_APT_KEY'"
TK_APT_KEY=$(printf '%s' "$TK_APT_KEY" | tr 'a-f' 'A-F')
url=${TK_APT_URL:-https://noomz.github.io/tunnelkeeper/apt}
default_url=
[ -n "${TK_APT_URL:-}" ] || default_url=" (default URL, not yet published)"

for tool in gpg dpkg-deb dpkg-scanpackages gzip xz sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || die "missing tool '$tool' (Ubuntu/Debian: apt-get install gnupg dpkg-dev xz-utils)"
done
gpg --batch --list-secret-keys "$TK_APT_KEY" >/dev/null 2>&1 || die "no secret key '$TK_APT_KEY' in the keyring (GNUPGHOME=${GNUPGHOME:-default})"

mkdir -p "$out"
out=$(cd "$out" && pwd)

for deb in "$@"; do
  [ -f "$deb" ] || die "not a file: $deb"
  pkg=$(dpkg-deb -f "$deb" Package)
  [ -n "$pkg" ] || die "no Package field in $deb"
  dest=$out/pool/main/${pkg%"${pkg#?}"}/$pkg
  mkdir -p "$dest"
  cp -f "$deb" "$dest/"
done
[ -d "$out/pool" ] || die "empty pool"

dist=$out/dists/$suite
rm -rf "$dist"
cd "$out"
for arch in $archs; do
  d=dists/$suite/main/binary-$arch
  mkdir -p "$d"
  dpkg-scanpackages -m --arch "$arch" pool >"$d/Packages" 2>/dev/null
  gzip -9nc "$d/Packages" >"$d/Packages.gz"
  xz -9ec "$d/Packages" >"$d/Packages.xz"
done

{
  echo "Origin: tunnelkeeper"
  echo "Label: tunnelkeeper"
  echo "Suite: $suite"
  echo "Codename: $suite"
  echo "Date: $(LC_ALL=C date -u '+%a, %d %b %Y %H:%M:%S UTC')"
  echo "Architectures: $archs"
  echo "Components: main"
  echo "SHA256:"
  (cd "$dist" && find main -type f | LC_ALL=C sort | while read -r f; do
    printf ' %s %16d %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$(wc -c <"$f" | tr -d ' ')" "$f"
  done)
} >"$dist/Release"

gpg --batch --yes --local-user "$TK_APT_KEY" --clearsign -o "$dist/InRelease" "$dist/Release"
gpg --batch --yes --local-user "$TK_APT_KEY" --armor --detach-sign -o "$dist/Release.gpg" "$dist/Release"

committed=$here/tunnelkeeper-archive-keyring.asc
if [ -f "$committed" ]; then
  want=$(gpg --batch --with-colons --list-keys "$TK_APT_KEY" | awk -F: '$1=="fpr"{print $10; exit}')
  have=$(gpg --batch --with-colons --show-keys "$committed" | awk -F: '$1=="fpr"{print $10; exit}')
  [ "$want" = "$have" ] || die "$committed holds key $have, but TK_APT_KEY is $want (primary fingerprints differ)"
  cp -f "$committed" "$out/tunnelkeeper-archive-keyring.asc"
else
  gpg --batch --yes --armor --export "$TK_APT_KEY" >"$out/tunnelkeeper-archive-keyring.asc"
fi
gpg --batch --yes --dearmor <"$out/tunnelkeeper-archive-keyring.asc" >"$out/tunnelkeeper-archive-keyring.gpg"
# Exactly one primary key, and it is TK_APT_KEY.
pubs=$(gpg --batch --with-colons --show-keys "$out/tunnelkeeper-archive-keyring.gpg" \
  | awk -F: '$1 == "pub" { p = 1; next } p && $1 == "fpr" { print $10; p = 0 }')
[ "$pubs" = "$TK_APT_KEY" ] || die "keyring must hold exactly primary key $TK_APT_KEY, holds: ${pubs//$'\n'/ }"

echo "apt-repo.sh: repo tree at $out"
echo "Users install the key (curl -fsSL $url/tunnelkeeper-archive-keyring.gpg | sudo tee /usr/share/keyrings/tunnelkeeper-archive-keyring.gpg >/dev/null) and add:"
echo "deb [signed-by=/usr/share/keyrings/tunnelkeeper-archive-keyring.gpg] $url $suite main$default_url"
