#!/usr/bin/env bash
# Pushes an apt repo tree (from apt-repo.sh) to branch gh-pages under apt/ (SPEC §C.pkg Linux, T35).
# Order (the index must list every published .deb):
#   1. packaging/linux/publish.sh seed <repo-tree>      published gh-pages apt/pool → <repo-tree>/pool
#   2. TK_APT_KEY=<fpr> packaging/linux/apt-repo.sh <repo-tree> <new .debs>   index over the whole pool
#   3. TK_PUBLISH=1 packaging/linux/publish.sh <repo-tree>
# Step 3 prints what it would push, and pushes only with TK_PUBLISH=1. It replaces apt/ with the tree and
# refuses when:
#   - the tree holds anything but dists/, pool/, tunnelkeeper-archive-keyring.{asc,gpg};
#   - dists/stable/InRelease or Release.gpg does not verify against the tree's own keyring (gpgv), the text
#     InRelease signs is not dists/stable/Release, or a SHA256 line of Release does not match the size and
#     hash of the file it names (checked on every publish, the first one too);
#   - a .deb published under apt/pool is missing from the tree's pool, differs, or is not in its Packages;
#   - gh-pages has a keyring and the new dists/stable/InRelease does not verify against it (gpgv), unless
#     TK_PUBLISH_NEW_KEY=1 (deliberate key change: users must fetch the new key).
# 'git ls-remote' decides whether gh-pages exists; any git or network failure aborts (an existing branch is
# never replaced by a new orphan). Never force-pushes (a non-fast-forward push fails). Never runs in CI.
set -euo pipefail

die() { echo "publish.sh: $*" >&2; exit 1; }

[ -z "${CI:-}" ] || die "refusing to run in CI"
seed=
if [ "${1:-}" = seed ]; then
  seed=1
  shift
fi
tree=${1:?usage: $0 [seed] <repo-tree>}
repo=$(cd "$(dirname "$0")/../.." && pwd)
remote=$(git -C "$repo" remote get-url origin)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# rev = gh-pages commit on origin, empty when the branch does not exist.
rc=0
git -C "$repo" ls-remote --exit-code origin refs/heads/gh-pages >/dev/null || rc=$?
case $rc in
  0)
    git -C "$repo" fetch -q --no-tags origin refs/heads/gh-pages || die "fetching gh-pages from $remote failed"
    rev=$(git -C "$repo" rev-parse --verify 'FETCH_HEAD^{commit}')
    ;;
  2) rev= ;;
  *) die "git ls-remote $remote failed (exit $rc): cannot tell whether gh-pages exists" ;;
esac
# Published .debs: "<blob> <path under apt/>".
published() {
  [ -z "$rev" ] || git -C "$repo" ls-tree -r "$rev" -- apt/pool | awk '$4 ~ /\.deb$/ { sub(/^apt\//, "", $4); print $3, $4 }'
}

if [ -n "$seed" ]; then
  mkdir -p "$tree"
  [ -n "$rev" ] || { echo "publish.sh: no gh-pages on $remote: nothing to seed"; exit 0; }
  n=0
  while read -r blob path; do
    dest=$tree/$path
    if [ -e "$dest" ]; then
      [ "$(git -C "$repo" hash-object "$dest")" = "$blob" ] || die "$dest differs from the published apt/$path"
      continue
    fi
    mkdir -p "$(dirname "$dest")"
    git -C "$repo" cat-file blob "$blob" >"$dest"
    n=$((n + 1))
  done < <(published)
  echo "publish.sh: seeded $n published .deb(s) from gh-pages $rev into $tree/pool"
  exit 0
fi

[ -d "$tree/dists/stable" ] && [ -d "$tree/pool" ] || die "$tree is not an apt repo tree (need dists/stable and pool)"
tree=$(cd "$tree" && pwd)
for f in "$tree"/* "$tree"/.[!.]* "$tree"/..?*; do
  [ -e "$f" ] || [ -L "$f" ] || continue
  case ${f##*/} in
    dists | pool | tunnelkeeper-archive-keyring.asc | tunnelkeeper-archive-keyring.gpg) ;;
    *) die "$tree holds ${f##*/}: only dists/, pool/ and tunnelkeeper-archive-keyring.* are published" ;;
  esac
done

# The tree is consistent and signed by its own keyring: what apt reads first (InRelease), the detached
# Release.gpg, and every index file Release lists.
dist=$tree/dists/stable
keyring=$tree/tunnelkeeper-archive-keyring.gpg
[ -f "$keyring" ] || die "$tree has no tunnelkeeper-archive-keyring.gpg"
for f in InRelease Release Release.gpg; do [ -f "$dist/$f" ] || die "$tree has no dists/stable/$f"; done
gpgv --keyring "$keyring" --output "$work/inrelease.txt" "$dist/InRelease" >"$work/gpgv.log" 2>&1 \
  || { cat "$work/gpgv.log" >&2; die "dists/stable/InRelease does not verify against $keyring"; }
cmp -s "$work/inrelease.txt" "$dist/Release" || die "dists/stable/InRelease signs other text than dists/stable/Release"
gpgv --keyring "$keyring" "$dist/Release.gpg" "$dist/Release" >"$work/gpgv.log" 2>&1 \
  || { cat "$work/gpgv.log" >&2; die "dists/stable/Release.gpg does not verify against $keyring"; }
awk '/^SHA256:/ { s = 1; next } /^[^ ]/ { s = 0 } s && NF == 3 { print }' "$dist/Release" >"$work/sha256"
[ -s "$work/sha256" ] || die "dists/stable/Release has no SHA256 lines"
sha256() { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi; }
while read -r hash size path; do
  f=$dist/$path
  [ -f "$f" ] || die "dists/stable/Release lists $path, which is not in $tree"
  [ "$(wc -c <"$f" | tr -d ' ')" = "$size" ] && [ "$(sha256 <"$f" | cut -d' ' -f1)" = "$hash" ] \
    || die "dists/stable/$path does not match its SHA256 line in dists/stable/Release (changed after signing?)"
done <"$work/sha256"
echo "publish.sh: InRelease and Release.gpg verify against the tree's keyring; $(wc -l <"$work/sha256" | tr -d ' ') index files match Release"

if [ -n "$rev" ]; then
  # Every published .deb stays: same bytes in the tree's pool and listed in its index.
  cat "$tree"/dists/stable/main/binary-*/Packages | sed -n 's/^Filename: //p' | LC_ALL=C sort -u >"$work/indexed"
  while read -r blob path; do
    [ -f "$tree/$path" ] || die "published apt/$path is missing from $tree (run: $0 seed $tree, then apt-repo.sh)"
    [ "$(git -C "$repo" hash-object "$tree/$path")" = "$blob" ] || die "$tree/$path differs from the published apt/$path"
    grep -qxF "$path" "$work/indexed" || die "published apt/$path is not in $tree's Packages (rerun apt-repo.sh)"
  done < <(published)
  # Same signing key as published, unless a key change is explicit.
  if git -C "$repo" cat-file -e "$rev:apt/tunnelkeeper-archive-keyring.gpg" 2>/dev/null; then
    git -C "$repo" cat-file blob "$rev:apt/tunnelkeeper-archive-keyring.gpg" >"$work/published.gpg"
    if gpgv --keyring "$work/published.gpg" "$tree/dists/stable/InRelease" >"$work/gpgv.log" 2>&1; then
      echo "publish.sh: InRelease verifies against the published keyring"
    elif [ "${TK_PUBLISH_NEW_KEY:-}" = 1 ]; then
      echo "publish.sh: WARNING: InRelease is signed by a new key (TK_PUBLISH_NEW_KEY=1); users must fetch the new keyring" >&2
    else
      cat "$work/gpgv.log" >&2
      die "InRelease does not verify against the keyring published on gh-pages (key change: set TK_PUBLISH_NEW_KEY=1)"
    fi
  fi
fi

echo "publish.sh: will push to $remote branch gh-pages${rev:+ (on $rev)}${rev:- (new branch)}, apt/ replaced by (no force):"
(cd "$tree" && find . -type f | LC_ALL=C sort | sed 's|^\./|  apt/|')
if [ "${TK_PUBLISH:-}" != 1 ]; then
  echo "publish.sh: nothing pushed. Set TK_PUBLISH=1 to publish." >&2
  exit 1
fi

# The commit is built in a temporary index: the checkout and its branches are not touched.
export GIT_INDEX_FILE=$work/index
if [ -n "$rev" ]; then
  git -C "$repo" read-tree "$rev"
  git -C "$repo" rm -r -q --cached --ignore-unmatch -- apt
else
  git -C "$repo" read-tree --empty
fi
mkdir -p "$work/stage/apt"
cp -R "$tree/." "$work/stage/apt/"
: >"$work/stage/.nojekyll"
git -C "$repo" --work-tree="$work/stage" add -f -- apt .nojekyll
new_tree=$(git -C "$repo" write-tree)
if [ -n "$rev" ] && [ "$new_tree" = "$(git -C "$repo" rev-parse "$rev^{tree}")" ]; then
  echo "publish.sh: gh-pages already up to date"
  exit 0
fi
commit=$(git -C "$repo" commit-tree "$new_tree" ${rev:+-p "$rev"} -m "apt repo: update")
git -C "$repo" push origin "$commit:refs/heads/gh-pages"
echo "publish.sh: pushed $commit"
