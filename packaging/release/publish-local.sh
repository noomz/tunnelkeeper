#!/usr/bin/env bash
# After the release workflow's finalize run published v<version>: the steps that need keys or files only
# the release machine has (SPEC §C.pkg, T36). Never in CI.
#
#   packaging/release/publish-local.sh <tag> [apt] [cask] [aur] [appcast]     (no step named: all four)
#
#   apt   publish.sh seed → apt-repo.sh (the 4 .debs) → publish.sh: gh-pages apt/ (pushed only with
#         TK_PUBLISH=1). Needs dpkg tools + gpg: Linux, or the container ci/linux_publish_test.sh uses.
#   cask  packaging/macos/cask.sh on the dmg → Casks/tunnelkeeper.rb. macOS (cask.sh uses BSD sed).
#   aur   packaging/aur/stamp.sh on the tarballs → packaging/aur/PKGBUILD (+ .SRCINFO with makepkg).
#   appcast  Sparkle feed (T63, packaging/release/appcast.sh): the dmg at its versioned release URL must
#         equal its SHA256SUMS line; signed with the login keychain key of TK_SPARKLE_ACCOUNT (public key =
#         tracked SUPublicEDKey); item merged into gh-pages appcast.xml (pushed only with TK_PUBLISH=1).
#         macOS. Run it after the release is published (Sparkle downloads from the release URL).
# Before any step: the assets (downloaded from the published release, or TK_RELEASE_DIR) are exactly the
# release set and match SHA256SUMS (assets.sh verify), and SHA256SUMS carries this repo's release
# workflow attestation from refs/tags/<tag> and from the commit that tag names on GitHub now
# (gh api repos/<repo>/commits/refs/tags/<tag>; a local tag of the same name must agree). SHA256SUMS is
# the only attested file finalize adds: the dmg (built off CI) is trusted through its line in it.
# Dry run unless TK_PUBLISH=1: publish.sh pushes nothing, and the cask/AUR files (PKGBUILD, and a
# .SRCINFO this run made or changed) are put back by an EXIT trap after their diff is shown; a failed
# run puts them back too. With TK_PUBLISH=1 and success they stay changed and the commit to make is
# printed; this script never commits or pushes anything itself (publish.sh pushes gh-pages).
#
# Env: TK_PUBLISH=1       publish (passed to publish.sh) and keep the stamped files.
#      TK_RELEASE_DIR     use these assets instead of downloading the release.
#      TK_APT_KEY         apt signing key fingerprint (apt step; see apt-repo.sh).
#      TK_APT_TREE        apt repo tree dir (default: a temp dir).
#      TK_SPARKLE_ACCOUNT login keychain account of the Sparkle key (appcast step).
#      TK_APPCAST_NOTES   release notes file for the appcast item: plain text, one note per line.
#      GITHUB_REPOSITORY  owner/repo (default noomz/tunnelkeeper).
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
log() { printf '== publish-local: %s\n' "$*" >&2; }
die() { printf 'publish-local: FAIL. %s\n' "$*" >&2; exit 1; }

[ -z "${CI:-}${GITHUB_ACTIONS:-}" ] || die "refusing to run in CI (keys and stamping stay on the release machine)"
tag=${1:-}
[ -n "$tag" ] || die "usage: $0 <tag> [apt] [cask] [aur] [appcast]"
shift
v=$("$repo/packaging/release/assets.sh" version-from-tag "$tag") || exit 1
gh_repo=${GITHUB_REPOSITORY:-noomz/tunnelkeeper}
steps=" $* "
[ "$steps" != "  " ] || steps=" apt cask aur appcast "
for s in $steps; do case $s in apt | cask | aur | appcast) ;; *) die "unknown step '$s' (apt, cask, aur, appcast)" ;; esac; done
want() { case $steps in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
dry=1
[ "${TK_PUBLISH:-}" != 1 ] || dry=

# Every requirement first: nothing runs when one is missing.
if want apt; then
  for t in dpkg-deb dpkg-scanpackages gpg gpgv; do
    command -v "$t" >/dev/null 2>&1 || die "apt step: no $t. Run it on Linux (Debian/Ubuntu: apt-get install dpkg-dev gnupg gpgv xz-utils), or in the container ci/linux_publish_test.sh uses: docker run --rm -it -v \"\$PWD\":/src -w /src ubuntu:24.04 (then: $0 $tag apt). Cask, AUR and appcast steps run here: $0 $tag cask aur appcast"
  done
  [ -n "${TK_APT_KEY:-}" ] || die "apt step: TK_APT_KEY (signing key fingerprint) is not set"
fi
if want cask; then
  [ "$(uname -s)" = Darwin ] || die "cask step: needs macOS (packaging/macos/cask.sh uses BSD sed): $0 $tag cask"
fi
command -v gh >/dev/null 2>&1 || die "no gh (GitHub CLI)"
stamped=()
want cask && stamped+=(Casks/tunnelkeeper.rb)
want aur && stamped+=(packaging/aur/PKGBUILD)
if [ ${#stamped[@]} -gt 0 ] && [ -n "$(git -C "$repo" status --porcelain -- "${stamped[@]}")" ]; then
  die "uncommitted changes in ${stamped[*]}: commit or revert them first (the diff shown must be this run's only)"
fi

work=$(mktemp -d)
# Put the stamped files back unless a TK_PUBLISH=1 run got to its end (keep=1): a dry run, or any failure.
# .SRCINFO (untracked, written by stamp.sh where makepkg exists): removed if this run made it, else its
# earlier content restored.
srcinfo=$repo/packaging/aur/.SRCINFO
had_srcinfo=
if want aur && [ -e "$srcinfo" ]; then cp -p "$srcinfo" "$work/srcinfo" && had_srcinfo=1; fi
keep=
restore() {
  [ -z "$keep" ] || return 0
  if [ ${#stamped[@]} -gt 0 ]; then git -C "$repo" checkout -q -- "${stamped[@]}" || echo "publish-local: could not put back ${stamped[*]}" >&2; fi
  if want aur; then
    if [ -n "$had_srcinfo" ]; then cp -p "$work/srcinfo" "$srcinfo"; else rm -f "$srcinfo"; fi
  fi
}
if want appcast; then
  # shellcheck source=packaging/release/appcast.sh
  . "$repo/packaging/release/appcast.sh"
fi
cleanup() {
  restore
  if want appcast; then appcast_cleanup; fi
  rm -rf "$work"
}
trap cleanup EXIT
if want appcast; then appcast_check; fi
if [ -n "${TK_RELEASE_DIR:-}" ]; then
  dir=$TK_RELEASE_DIR
  log "assets from TK_RELEASE_DIR=$dir"
else
  draft=$(gh release view "$tag" -R "$gh_repo" --json isDraft --jq .isDraft) || die "no release $tag on $gh_repo"
  [ "$draft" = false ] || die "release $tag is still a draft: run the finalize job first"
  dir=$work/assets
  log "download release $tag from $gh_repo"
  gh release download "$tag" -R "$gh_repo" --dir "$dir" || die "download of release $tag failed"
fi
"$repo/packaging/release/assets.sh" verify "$v" "$dir" >&2 || exit 1
# The commit the tag names on GitHub now (annotated tags dereferenced by the commits API).
commit=$(gh api "repos/$gh_repo/commits/refs/tags/$tag" --jq .sha) || die "cannot resolve $tag on $gh_repo"
[[ $commit =~ ^[0-9a-f]{40}$ ]] || die "$tag on $gh_repo resolved to '$commit', not a commit sha"
if local_commit=$(git -C "$repo" rev-parse -q --verify "refs/tags/$tag^{commit}" 2>/dev/null); then
  [ "$local_commit" = "$commit" ] || die "local tag $tag is $local_commit, GitHub's is $commit: moved tag?"
fi
gh attestation verify "$dir/SHA256SUMS" --repo "$gh_repo" --signer-workflow "$gh_repo/.github/workflows/release.yml" \
  --source-ref "refs/tags/$tag" --source-digest "$commit" --deny-self-hosted-runners >&2 \
  || die "SHA256SUMS has no attestation from $gh_repo .github/workflows/release.yml at refs/tags/$tag ($commit)"

if want apt; then
  tree=${TK_APT_TREE:-$work/apt}
  log "apt: seed $tree from gh-pages"
  "$repo/packaging/linux/publish.sh" seed "$tree" >&2
  log "apt: index + sign (TK_APT_KEY)"
  "$repo/packaging/linux/apt-repo.sh" "$tree" "$dir"/tunnelkeeper_"$v"_*.deb "$dir"/tunnelkeeper-gui_"$v"_*.deb >&2
  log "apt: publish.sh${dry:+ (dry run)}"
  rc=0
  "$repo/packaging/linux/publish.sh" "$tree" >"$work/publish.log" 2>&1 || rc=$?
  cat "$work/publish.log" >&2
  # publish.sh exits 1 in a dry run after its checks pass; any other failure stops here.
  if [ "$rc" != 0 ] && ! { [ -n "$dry" ] && [ "$rc" = 1 ] && tail -1 "$work/publish.log" | grep -qF 'Set TK_PUBLISH=1 to publish.'; }; then
    die "publish.sh failed (exit $rc)"
  fi
fi
if want cask; then
  log "cask"
  "$repo/packaging/macos/cask.sh" "$dir/Tunnelkeeper-$v-arm64.dmg" >&2
fi
if want aur; then
  log "aur"
  "$repo/packaging/aur/stamp.sh" "$v" "$dir/tunnelkeeper-$v-linux-amd64.tar.gz" "$dir/tunnelkeeper-$v-linux-arm64.tar.gz" >&2
fi
if want appcast; then
  log "appcast${dry:+ (dry run)}"
  appcast_publish "$dir/SHA256SUMS"
fi

if [ ${#stamped[@]} -gt 0 ]; then
  echo "publish-local: changes from this run:"
  git -C "$repo" --no-pager diff -- "${stamped[@]}"
  if [ -n "$dry" ]; then
    echo "publish-local: dry run: ${stamped[*]} put back on exit; nothing pushed. Set TK_PUBLISH=1 to publish and keep them."
  else
    keep=1
    echo "publish-local: commit them (and push when you choose):"
    echo "  git -C $repo commit -s -m 'Release $tag: stamp cask and AUR' -- ${stamped[*]}"
    want aur && echo "  AUR: packaging/aur/.SRCINFO regenerated only where makepkg exists (see stamp.sh output)"
  fi
elif [ -n "$dry" ]; then
  echo "publish-local: dry run: nothing pushed. Set TK_PUBLISH=1 to publish."
fi
echo "publish-local: ok ($tag:$steps)"
