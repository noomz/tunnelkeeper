#!/usr/bin/env bash
# The exact GitHub Release asset set for one version (SPEC §C.pkg Releases, T36), and its SHA256SUMS.
#
#   packaging/release/assets.sh draft <version> <dir>     dir = the set minus the dmg and SHA256SUMS (CI)
#   packaging/release/assets.sh final <version> <dir>     dir = the set minus SHA256SUMS; writes SHA256SUMS
#   packaging/release/assets.sh verify <version> <dir>    dir = the whole set; every SHA256SUMS line checks
#   packaging/release/assets.sh version-from-tag <tag>    prints <version> for tag v<workspace version>
#   packaging/release/assets.sh same <dir-a> <dir-b>      same names, every file byte-identical (cmp):
#                                                         a re-download is what was checked, not just
#                                                         consistent with its own SHA256SUMS
#
# <version> must be the [workspace.package] version in Cargo.toml. Any missing, extra (dotfiles and dirs
# too), empty or non-regular file fails, named. SHA256SUMS: 'sha256sum -c' lines, LC_ALL=C sorted by name,
# every other asset exactly once, nothing else.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
die() { printf 'assets.sh: FAIL. %s\n' "$*" >&2; exit 1; }
usage="usage: $0 <draft|final|verify> <version> <dir> | $0 version-from-tag <tag> | $0 same <dir-a> <dir-b>"

sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

workspace=$(awk -F'"' '/^\[/ { s = ($0 == "[workspace.package]") } s && /^version *=/ { print $2; exit }' "$repo/Cargo.toml")
[ -n "$workspace" ] || die "no [workspace.package] version in $repo/Cargo.toml"

mode=${1:-}
if [ "$mode" = version-from-tag ]; then
  tag=${2-}
  [ "$tag" = "v$workspace" ] || die "tag '$tag' is not v$workspace (the workspace version in Cargo.toml)"
  echo "$workspace"
  exit 0
fi
if [ "$mode" = same ]; then
  [ $# = 3 ] && [ -d "$2" ] && [ -d "$3" ] || die "$usage"
  entries() { for f in "$1"/* "$1"/.[!.]* "$1"/..?*; do if [ -e "$f" ] || [ -L "$f" ]; then echo "${f##*/}"; fi; done | LC_ALL=C sort; }
  ea=$(entries "$2")
  eb=$(entries "$3")
  problems=()
  while IFS= read -r n; do
    [ -n "$n" ] || continue
    if ! printf '%s\n' "$eb" | grep -qxF -- "$n"; then problems+=("$n: in $2, not in $3")
    elif ! printf '%s\n' "$ea" | grep -qxF -- "$n"; then problems+=("$n: in $3, not in $2")
    elif [ -L "$2/$n" ] || [ -L "$3/$n" ] || [ ! -f "$2/$n" ] || [ ! -f "$3/$n" ]; then problems+=("$n: not a regular file")
    elif ! cmp -s "$2/$n" "$3/$n"; then problems+=("$n: bytes differ")
    fi
  done < <(printf '%s\n%s\n' "$ea" "$eb" | LC_ALL=C sort -u)
  if [ ${#problems[@]} -gt 0 ]; then
    printf 'assets.sh: %s\n' "${problems[@]}" >&2
    die "$3 is not byte for byte $2 (${#problems[@]} problem(s) above)"
  fi
  echo "assets.sh: $3 is byte for byte $2 ($(printf '%s\n' "$ea" | grep -c .) files)"
  exit 0
fi
case $mode in draft | final | verify) ;; *) die "$usage" ;; esac
[ $# = 3 ] || die "$usage"
v=$2
dir=$3
[ "$v" = "$workspace" ] || die "version '$v' is not the workspace version $workspace (Cargo.toml)"
[ -d "$dir" ] || die "no directory $dir"

# The set, minus the dmg (built off CI) and SHA256SUMS (written by final).
names=()
for a in amd64 arm64; do
  names+=("tunnelkeeper_${v}_$a.deb" "tunnelkeeper-gui_${v}_$a.deb" "tunnelkeeper-$v-linux-$a.tar.gz")
done
names+=("tunnelkeeper-$v-engine-sources.tar.gz" THIRD-PARTY-LICENSES)
case $mode in
  final) names+=("Tunnelkeeper-$v-arm64.dmg") ;;
  verify) names+=("Tunnelkeeper-$v-arm64.dmg" SHA256SUMS) ;;
esac

problems=()
for n in "${names[@]}"; do
  f=$dir/$n
  if [ -L "$f" ] || { [ -e "$f" ] && [ ! -f "$f" ]; }; then problems+=("$n: not a regular file")
  elif [ ! -e "$f" ]; then problems+=("$n: missing")
  elif [ ! -s "$f" ]; then problems+=("$n: empty")
  fi
done
for f in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
  [ -e "$f" ] || [ -L "$f" ] || continue
  n=${f##*/}
  case " ${names[*]} " in *" $n "*) ;; *) problems+=("$n: not a release asset for $v") ;; esac
done
if [ ${#problems[@]} -gt 0 ]; then
  printf 'assets.sh: %s\n' "${problems[@]}" >&2
  die "$dir is not the $mode asset set for $v (${#problems[@]} problem(s) above)"
fi

case $mode in
  draft) echo "assets.sh: $dir holds the draft set for $v (${#names[@]} files)" ;;
  final)
    (cd "$dir" && printf '%s\n' "${names[@]}" | LC_ALL=C sort | while IFS= read -r n; do
      printf '%s  %s\n' "$(sha256 "$n")" "$n"
    done) >"$dir/SHA256SUMS.tmp"
    mv "$dir/SHA256SUMS.tmp" "$dir/SHA256SUMS"
    echo "assets.sh: wrote $dir/SHA256SUMS (${#names[@]} files)"
    ;;
  verify)
    want=$(for n in "${names[@]}"; do [ "$n" = SHA256SUMS ] || echo "$n"; done | LC_ALL=C sort)
    got=$(awk '{ print $2 }' "$dir/SHA256SUMS")
    while IFS= read -r line; do
      [[ $line =~ ^[0-9a-f]{64}\ \ [^/[:space:]]+$ ]] || problems+=("SHA256SUMS: malformed line '$line'")
    done <"$dir/SHA256SUMS"
    [ "$got" = "$(printf '%s\n' "$got" | LC_ALL=C sort -u)" ] || problems+=("SHA256SUMS: not LC_ALL=C sorted, or a name listed twice")
    while IFS= read -r n; do
      printf '%s\n' "$want" | grep -qxF -- "$n" || problems+=("$n: listed in SHA256SUMS but not a release asset (or SHA256SUMS itself)")
    done < <(printf '%s\n' "$got" | LC_ALL=C sort -u)
    for n in $want; do
      h=$(awk -v n="$n" '$2 == n { print $1; exit }' "$dir/SHA256SUMS")
      if [ -z "$h" ]; then problems+=("$n: not listed in SHA256SUMS")
      elif [ "$(sha256 "$dir/$n")" != "$h" ]; then problems+=("$n: sha256 differs from its SHA256SUMS line")
      fi
    done
    if [ ${#problems[@]} -gt 0 ]; then
      printf 'assets.sh: %s\n' "${problems[@]}" >&2
      die "$dir/SHA256SUMS does not check (${#problems[@]} problem(s) above)"
    fi
    echo "assets.sh: $dir holds the release set for $v; every SHA256SUMS line checks"
    ;;
esac
