#!/usr/bin/env bash
# Release asset tunnelkeeper-<version>-engine-sources.tar.gz (SPEC §C.pkg Releases, §C.lic: the Engine
# source duty is met by shipping sources with each release). Taken from the pinned Engine bundle
# engines-<hash> (packaging/engines-fetch.sh: tarball vs packaging/engines.sha256, then its SHA256SUMS),
# never from a local dir: TK_ENGINES / TK_DEV_ENGINES are refused.
#
#   packaging/release/engine-sources.sh <version> <out-dir>
#
# Tarball root tunnelkeeper-<version>-engine-sources/: sources/ (upstream tarballs + signatures),
# patches/, scripts/ (build scripts, engines.lock, keys/), THIRD-PARTY-LICENSES.engines, and SOURCES.sha256
# (named so it cannot collide with sources/ on a case-insensitive file system: the bundle id, its pinned tarball sha256, and each file's sha256 as the bundle's SHA256SUMS lists it).
# Fails when a part is missing, a source or signature named in the bundle's scripts/engines.lock is not in
# sources/, or a packed file has no SHA256SUMS line.
# Env: TK_ENGINES_CACHE (as packaging/linux/build.sh), SOURCE_DATE_EPOCH (tar mtimes; default: last commit
#   time). GNU tar: sorted names, owner 0:0, fixed mtime, gzip -n. bsdtar (macOS): the same through a
#   sorted file list and a touched copy (byte-identical between runs here, not to the GNU tar output).
# Prints the tarball path on stdout.
set -euo pipefail
umask 022
repo=$(cd "$(dirname "$0")/../.." && pwd)
log() { printf '== engine-sources: %s\n' "$*" >&2; }
die() { printf 'engine-sources: FAIL. %s\n' "$*" >&2; exit 1; }

v=${1:-}
out=${2:-}
[ -n "$v" ] && [ -n "$out" ] || die "usage: $0 <version> <out-dir>"
workspace=$(awk -F'"' '/^\[/ { s = ($0 == "[workspace.package]") } s && /^version *=/ { print $2; exit }' "$repo/Cargo.toml")
[ "$v" = "$workspace" ] || die "version '$v' is not the workspace version '$workspace' (Cargo.toml)"
[ -z "${TK_ENGINES:-}${TK_DEV_ENGINES:-}" ] || die "TK_ENGINES / TK_DEV_ENGINES set: release sources come from the pinned bundle only"
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$repo" log -1 --format=%ct)}

# shellcheck source=packaging/engines-fetch.sh
. "$repo/packaging/engines-fetch.sh"
bundle=$(engines_bundle "$repo/packaging/engines.sha256") || exit 1
id=${bundle##*/}
pin=$(awk -v f="$id.tar.gz" '$1 !~ /^#/ && $2 == f { print $1 }' "$repo/packaging/engines.sha256")

for d in sources patches scripts; do [ -d "$bundle/$d" ] || die "bundle $id has no $d/"; done
[ -f "$bundle/THIRD-PARTY-LICENSES.engines" ] || die "bundle $id has no THIRD-PARTY-LICENSES.engines"
lock=$bundle/scripts/engines.lock
[ -f "$lock" ] || die "bundle $id has no scripts/engines.lock"
# Lock rows: name version os url sha256 sig ...; the file is the URL's basename, its signature + sig suffix.
need=$(awk '$1 !~ /^#/ && NF >= 6 { n = split($4, p, "/"); print p[n]; if ($6 != "-") print p[n] $6 }' "$lock")
[ -n "$need" ] || die "$id scripts/engines.lock names no source"
for f in $need; do [ -f "$bundle/sources/$f" ] || die "bundle $id: sources/$f (scripts/engines.lock) is missing"; done

name=tunnelkeeper-$v-engine-sources
work=$(mktemp -d)
tarball=
# No half-written tarball survives a failure.
trap 'rm -rf "$work"; [ -z "$tarball" ] || rm -f "$tarball.tmp"' EXIT
stage=$work/$name
mkdir -p "$stage"
cp -R "$bundle/sources" "$bundle/patches" "$bundle/scripts" "$bundle/THIRD-PARTY-LICENSES.engines" "$stage/"
files=$(cd "$stage" && find . -type f | sed 's|^\./||' | LC_ALL=C sort)
{
  echo "# Engine sources for tunnelkeeper $v: Engine bundle $id (release tarball sha256 $pin)."
  echo "# Each line is the sha256 the bundle's SHA256SUMS lists. Check: grep -v '^#' SOURCES.sha256 | sha256sum -c"
  for f in $files; do
    h=$(awk -v f="$f" '$2 == f { print $1; exit }' "$bundle/SHA256SUMS")
    [ -n "$h" ] || die "bundle $id: $f has no line in its SHA256SUMS"
    printf '%s  %s\n' "$h" "$f"
  done
} >"$stage/SOURCES.sha256"
grep -v '^#' "$stage/SOURCES.sha256" >"$work/sums"
chk=$(cd "$stage" && engines_sha256 --quiet -c "$work/sums" 2>&1) || die "copied files differ from the bundle's SHA256SUMS: $chk"

chmod -R u=rwX,go=rX "$stage"
mkdir -p "$out"
tarball=$(cd "$out" && pwd)/$name.tar.gz
rm -f "$tarball" # an older run's file must not pass for this one
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
  tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" -cf - "$name" | gzip -9n >"$tarball.tmp"
else
  # bsdtar has no --sort / --mtime: fixed mtimes on the copy, names in C order, no xattrs or AppleDouble.
  stamp=$(date -u -r "$epoch" +%Y%m%d%H%M.%S 2>/dev/null || date -u -d "@$epoch" +%Y%m%d%H%M.%S)
  (cd "$work" && find "$name" -exec env TZ=UTC touch -h -t "$stamp" {} +)
  (cd "$work" && find "$name" | LC_ALL=C sort >"$work/list")
  (cd "$work" && COPYFILE_DISABLE=1 tar --format ustar --uid 0 --gid 0 --uname root --gname root --no-xattrs \
    --no-mac-metadata --no-acls -n -T "$work/list" -cf -) | gzip -9n >"$tarball.tmp"
fi
mv "$tarball.tmp" "$tarball"
log "ok: $tarball ($id, $(printf '%s\n' "$files" | wc -l | tr -d ' ') files)"
echo "$tarball"
