#!/usr/bin/env bash
# Pins an Engine bundle release in packaging/engines.sha256 (SPEC §C.pkg, V12; packaging/engines-fetch.sh
# enforces it). Downloads <id>.tar.gz from the GitHub Release <id>, prints its sha256 next to the release's
# own .sha256 asset and GitHub's asset digest, and appends '<hex>  <id>.tar.gz' only when all three agree.
# Read-only on GitHub (gh, authenticated). Commit the file afterwards.
# Maintainer flow when engines/** changes: 1. merge the PR that changes engines/**; 2. the engines
# workflow publishes the pre-release engines-<hash> on main; run this script with that id and commit
# packaging/engines.sha256 (the release does not exist before the merge, so the PR cannot carry the pin).
#
#   packaging/engines-pin.sh engines-<hash>
set -euo pipefail
die() { printf 'engines-pin: %s\n' "$*" >&2; exit 1; }
id=${1:-}
[[ $id =~ ^engines-[0-9a-f]{16}$ ]] || die "usage: $0 engines-<16 hex> (engines/hash.sh prints the hash)"
repo=$(cd "$(dirname "$0")/.." && pwd)
pin=$repo/packaging/engines.sha256
gh_repo=${GITHUB_REPOSITORY:-noomz/tunnelkeeper}
sha256() { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi; }

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
gh release download "$id" --dir "$d" -R "$gh_repo" -p "$id.tar.gz" -p "$id.tar.gz.sha256" \
  || die "no release $id in $gh_repo"
local_sum=$(sha256 <"$d/$id.tar.gz" | cut -d' ' -f1)
release_sum=$(awk -v f="$id.tar.gz" '$2 == f || $2 == "*" f { print $1 }' "$d/$id.tar.gz.sha256")
digest=$(gh api "repos/$gh_repo/releases/tags/$id" --jq ".assets[] | select(.name == \"$id.tar.gz\") | .digest // \"\"")
digest=${digest#sha256:}
printf 'downloaded tarball   %s\nrelease .sha256      %s\nGitHub asset digest  %s\n' \
  "$local_sum" "${release_sum:-(none)}" "${digest:-(none)}"
[ "${#local_sum}" = 64 ] && [ "$release_sum" = "$local_sum" ] && [ "$digest" = "$local_sum" ] \
  || die "the three differ (or one is missing): not pinned"

pinned=$(awk -v f="$id.tar.gz" '$1 !~ /^#/ && $2 == f { print $1 }' "$pin")
if [ -n "$pinned" ]; then
  [ "$pinned" = "$local_sum" ] || die "$pin already pins $id.tar.gz to $pinned: not changing it"
  echo "engines-pin: $id already pinned in $pin"
  exit 0
fi
printf '%s  %s\n' "$local_sum" "$id.tar.gz" >>"$pin"
echo "engines-pin: appended $id to $pin; commit it"
