#!/usr/bin/env bash
# Test of packaging/release/publish-local.sh (T36) in a throwaway clone whose origin is a local bare repo:
# never a real remote, never this checkout's Casks/ or PKGBUILD. Assets come from TK_RELEASE_DIR (dummy
# release set + SHA256SUMS from assets.sh final); gh is a stub that logs its arguments.
#   Linux: apt (throwaway gpg key; dry run, then TK_PUBLISH=1 into the bare origin) + aur; cask refused.
#   macOS: cask + aur; apt refused with the dpkg hint.
# Run both: ci/release_publish_local_test.sh here on macOS, and on Linux (or from macOS in a container):
#   docker run --rm -v "$PWD":/src:ro -e CI=1 ubuntu:24.04 /src/ci/release_publish_local_test.sh
# As root with CI=1 or TK_TEST_INSTALL_DEPS=1 (Linux) it installs its own apt deps. publish-local.sh
# refuses CI, so the test runs it with CI and GITHUB_ACTIONS unset.
# shellcheck disable=SC2015  # "cmd && ok || bad": ok never fails
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
os=$(uname -s)

need="git tar gzip"
[ "$os" != Linux ] || need="$need gpg gpgv dpkg-deb dpkg-scanpackages xz"
missing() { for t in $need; do command -v "$t" >/dev/null 2>&1 || return 0; done; return 1; }
if [ "$os" = Linux ] && missing && { [ -n "${CI:-}" ] || [ -n "${TK_TEST_INSTALL_DEPS:-}" ]; } && [ "$(id -u)" = 0 ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq && apt-get install -y -qq git gnupg gpgv dpkg-dev xz-utils >/dev/null
fi
for t in $need; do command -v "$t" >/dev/null 2>&1 || { echo "release_publish_local_test: missing $t" >&2; exit 2; }; done

work=$(mktemp -d)
trap '{ command -v gpgconf >/dev/null && gpgconf --kill all; } 2>/dev/null || true; rm -rf "$work"' EXIT
export GNUPGHOME=$work/gnupg
mkdir -m700 "$GNUPGHOME"
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
export GIT_CONFIG_NOSYSTEM=1 HOME=$work/home
mkdir -p "$HOME"
unset TK_PUBLISH TK_APT_KEY TK_APT_TREE TK_RELEASE_DIR
fails=0
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fails=$((fails + 1)); }
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

# Throwaway clone + bare origin, holding only what publish-local.sh runs and stamps.
origin=$work/origin.git
git init -q --bare "$origin"
git -C "$origin" symbolic-ref HEAD refs/heads/main
clone=$work/clone
git init -q "$clone"
git -C "$clone" checkout -q -b main
for f in Cargo.toml Casks/tunnelkeeper.rb packaging/release/assets.sh packaging/release/publish-local.sh \
  packaging/release/appcast.sh packaging/release/appcast.py packaging/linux/publish.sh packaging/linux/apt-repo.sh packaging/macos/cask.sh packaging/aur/stamp.sh \
  packaging/aur/PKGBUILD packaging/aur/tunnelkeeper.sysusers; do
  mkdir -p "$clone/$(dirname "$f")"
  cp -p "$src/$f" "$clone/$f"
done
git -C "$clone" add -A
git -C "$clone" commit -q -m init
git -C "$clone" remote add origin "$origin"
git -C "$clone" push -q origin main
pl_script=$clone/packaging/release/publish-local.sh
v=$(awk -F'"' '/^\[/ { s = ($0 == "[workspace.package]") } s && /^version *=/ { print $2; exit }' "$clone/Cargo.toml")
tag=v$v

# gh stub: logs every call; 'api …/commits/refs/tags/…' prints FAKE_GH_SHA; 'attestation verify' exits
# FAKE_GH_ATTEST_RC; anything else is unexpected. makepkg stub: writes .SRCINFO, or fails part way
# (FAKE_MAKEPKG_FAIL=1) after stamp.sh has already stamped PKGBUILD.
mkdir -p "$work/bin"
cat >"$work/bin/gh" <<'EOF'
#!/bin/sh
echo "$*" >>"$FAKE_GH_LOG"
case "$1 $2" in
  "attestation verify") exit "${FAKE_GH_ATTEST_RC:-0}" ;;
  "api repos/noomz/tunnelkeeper/commits/refs/tags/"*) echo "$FAKE_GH_SHA"; exit 0 ;;
esac
echo "gh stub: unexpected call: $*" >&2
exit 9
EOF
cat >"$work/bin/makepkg" <<'EOF'
#!/bin/sh
echo "pkgbase = tunnelkeeper-bin (stub)"
[ -z "${FAKE_MAKEPKG_FAIL:-}" ] || { echo "makepkg stub: failing" >&2; exit 1; }
EOF
chmod +x "$work/bin/gh" "$work/bin/makepkg"
export FAKE_GH_LOG=$work/gh.log FAKE_GH_SHA=0123456789abcdef0123456789abcdef01234567

# Release set.
rel=$work/rel
mkdir -p "$rel"
mkdeb() { # <pkg> <arch>
  local f=$rel/$1_${v}_$2.deb d=$work/deb-$1-$2
  if [ "$os" = Linux ]; then
    mkdir -p "$d/DEBIAN" "$d/usr/share/doc/$1"
    printf 'Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: t <t@example.invalid>\nDescription: dummy\n' "$1" "$v" "$2" >"$d/DEBIAN/control"
    echo "$1 $2" >"$d/usr/share/doc/$1/note"
    dpkg-deb --root-owner-group --build "$d" "$f" >/dev/null
  else
    echo "dummy $1 $2" >"$f"
  fi
}
for a in amd64 arm64; do
  mkdeb tunnelkeeper "$a"
  mkdeb tunnelkeeper-gui "$a"
  mkdir -p "$work/tar/tunnelkeeper-$v-linux-$a/usr/bin"
  echo "$a" >"$work/tar/tunnelkeeper-$v-linux-$a/usr/bin/tunnelkeeper"
  tar -C "$work/tar" -czf "$rel/tunnelkeeper-$v-linux-$a.tar.gz" "tunnelkeeper-$v-linux-$a"
done
echo dmg >"$rel/Tunnelkeeper-$v-arm64.dmg"
echo src >"$rel/tunnelkeeper-$v-engine-sources.tar.gz"
echo lic >"$rel/THIRD-PARTY-LICENSES"
"$clone/packaging/release/assets.sh" final "$v" "$rel" >/dev/null

pl() { # <args...>: publish-local.sh outside CI with the gh stub; log in $work/pl.log
  : >"$FAKE_GH_LOG"
  env -u CI -u GITHUB_ACTIONS -u GITHUB_REPOSITORY PATH="$work/bin:$PATH" TK_RELEASE_DIR="${REL:-$rel}" \
    "$pl_script" "$@" >"$work/pl.log" 2>&1
}
refused() { # <check> <log substring> <args...>: fails, log names why, clone unchanged
  local name=$1 want=$2
  shift 2
  if pl "$@"; then bad "$name (passed)"; cat "$work/pl.log"; return; fi
  grep -qF -- "$want" "$work/pl.log" && [ -z "$(git -C "$clone" status --porcelain)" ] && ok "$name" \
    || { bad "$name (want '$want', clean clone)"; cat "$work/pl.log"; git -C "$clone" status --short; }
}
clean() { [ -z "$(git -C "$clone" status --porcelain)" ]; }

# Refusals common to both OSes.
if CI=1 PATH="$work/bin:$PATH" TK_RELEASE_DIR=$rel "$pl_script" "$tag" aur >"$work/pl.log" 2>&1; then bad "CI=1 refused (passed)"; else
  grep -qF 'refusing to run in CI' "$work/pl.log" && ok "CI=1 refused" || bad "CI=1 refused"
fi
refused "tag without v refused" "tag '$v' is not $tag" "$v" aur
refused "pre-release tag refused" "tag '$tag-rc1' is not $tag" "$tag-rc1" aur
refused "unknown step refused" "unknown step 'brew'" "$tag" brew
FAKE_GH_ATTEST_RC=1 refused "SHA256SUMS without attestation refused" "SHA256SUMS has no attestation" "$tag" aur
expect="api repos/noomz/tunnelkeeper/commits/refs/tags/$tag --jq .sha
attestation verify $rel/SHA256SUMS --repo noomz/tunnelkeeper --signer-workflow noomz/tunnelkeeper/.github/workflows/release.yml --source-ref refs/tags/$tag --source-digest $FAKE_GH_SHA --deny-self-hosted-runners"
[ "$(cat "$FAKE_GH_LOG")" = "$expect" ] && ok "gh attestation verify: repo, release.yml signer, tag source ref, tag commit digest" \
  || bad "gh attestation verify args: $(cat "$FAKE_GH_LOG")"
FAKE_GH_SHA=not-a-sha refused "tag resolving to a non-sha refused" "resolved to 'not-a-sha'" "$tag" aur
git -C "$clone" tag "$tag"
refused "local tag on another commit than GitHub's refused" "moved tag?" "$tag" aur
git -C "$clone" tag -d "$tag" >/dev/null
cp -R "$rel" "$work/rel-bad"
printf 'X' | dd of="$work/rel-bad/tunnelkeeper-$v-linux-amd64.tar.gz" bs=1 seek=0 conv=notrunc 2>/dev/null
REL=$work/rel-bad refused "asset changed after SHA256SUMS refused" "tunnelkeeper-$v-linux-amd64.tar.gz: sha256 differs" "$tag" aur
[ ! -s "$FAKE_GH_LOG" ] && ok "  ... before gh is called" || bad "  ... gh called: $(cat "$FAKE_GH_LOG")"
echo "# local edit" >>"$clone/packaging/aur/PKGBUILD"
if pl "$tag" aur; then bad "uncommitted PKGBUILD refused (passed)"; else
  grep -qF 'uncommitted changes in packaging/aur/PKGBUILD' "$work/pl.log" && ok "uncommitted PKGBUILD refused" || { bad "uncommitted PKGBUILD refused"; cat "$work/pl.log"; }
fi
git -C "$clone" checkout -q -- packaging/aur/PKGBUILD

# AUR: dry run shows the diff and puts the file back; TK_PUBLISH=1 keeps it and prints the commit.
s64=$(sha "$rel/tunnelkeeper-$v-linux-amd64.tar.gz")
if pl "$tag" aur && grep -qF "+sha256sums_x86_64=('$s64')" "$work/pl.log" && grep -qF 'dry run' "$work/pl.log" && clean; then
  ok "aur dry run: diff shows the tarball sha256, PKGBUILD put back"
else bad "aur dry run"; cat "$work/pl.log"; fi
[ ! -e "$clone/packaging/aur/.SRCINFO" ] && ok "  ... and the .SRCINFO it made removed" || bad "  ... .SRCINFO left behind"
if TK_PUBLISH=1 pl "$tag" aur && grep -qF "git -C $clone commit -s" "$work/pl.log" \
  && grep -qx "sha256sums_x86_64=('$s64')" "$clone/packaging/aur/PKGBUILD" && [ -f "$clone/packaging/aur/.SRCINFO" ] \
  && [ "$(git -C "$clone" rev-list --count HEAD)" = 1 ]; then
  ok "aur with TK_PUBLISH=1: PKGBUILD + .SRCINFO stamped and kept, commit printed, nothing committed"
else bad "aur with TK_PUBLISH=1"; cat "$work/pl.log"; fi
git -C "$clone" checkout -q -- packaging/aur/PKGBUILD
rm -f "$clone/packaging/aur/.SRCINFO"
# An untracked .SRCINFO from before the run is restored, not deleted.
echo "keep me" >"$clone/packaging/aur/.SRCINFO"
if pl "$tag" aur && [ "$(cat "$clone/packaging/aur/.SRCINFO")" = "keep me" ]; then ok "aur dry run: earlier .SRCINFO restored"
else bad "aur dry run: earlier .SRCINFO restored"; cat "$work/pl.log"; fi
rm -f "$clone/packaging/aur/.SRCINFO"
# A step failing after PKGBUILD was stamped (makepkg fails): everything put back, with TK_PUBLISH=1 too.
for pub in "" 1; do
  if TK_PUBLISH=$pub FAKE_MAKEPKG_FAIL=1 pl "$tag" aur; then bad "aur failing after stamping (TK_PUBLISH=$pub): passed"
  elif grep -qF 'makepkg stub: failing' "$work/pl.log" && clean && [ ! -e "$clone/packaging/aur/.SRCINFO" ]; then ok "aur failing after stamping (TK_PUBLISH=${pub:-unset}): fails, tree clean"
  else bad "aur failing after stamping (TK_PUBLISH=$pub): tree not clean"; git -C "$clone" status --short; fi
done

if [ "$os" = Linux ]; then
  refused "cask on Linux refused" "cask step: needs macOS" "$tag" cask
  refused "appcast on Linux refused" "appcast step: needs macOS" "$tag" appcast
  refused "apt without TK_APT_KEY refused" "TK_APT_KEY" "$tag" apt
  gpg --batch --passphrase '' --quick-generate-key "rel <rel@example.invalid>" ed25519 sign never >/dev/null 2>&1
  key=$(gpg --batch --with-colons --list-keys rel 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}')
  if TK_APT_KEY=$key TK_APT_TREE=$work/tree pl "$tag" apt && grep -qF 'nothing pushed' "$work/pl.log" \
    && [ -f "$work/tree/dists/stable/InRelease" ] && [ -f "$work/tree/pool/main/t/tunnelkeeper-gui/tunnelkeeper-gui_${v}_arm64.deb" ] \
    && ! git -C "$origin" rev-parse -q --verify refs/heads/gh-pages >/dev/null; then
    ok "apt dry run: tree signed with the throwaway key, both archs; gh-pages not created"
  else bad "apt dry run"; cat "$work/pl.log"; fi
  rm -rf "$work/tree"
  # gh-pages already holds the Sparkle feed (appcast step, macOS): the apt publish replaces apt/ only.
  git init -q "$work/pages"
  git -C "$work/pages" checkout -q -b gh-pages
  echo '<rss version="2.0"/>' >"$work/pages/appcast.xml"
  git -C "$work/pages" add appcast.xml
  git -C "$work/pages" commit -q -m appcast
  git -C "$work/pages" push -q "$origin" gh-pages
  feed_blob=$(git -C "$origin" rev-parse refs/heads/gh-pages:appcast.xml)
  if TK_PUBLISH=1 TK_APT_KEY=$key TK_APT_TREE=$work/tree pl "$tag" apt \
    && git -C "$origin" ls-tree -r --name-only refs/heads/gh-pages | grep -qx "apt/pool/main/t/tunnelkeeper/tunnelkeeper_${v}_amd64.deb"; then
    ok "apt with TK_PUBLISH=1: publish.sh pushed gh-pages to the (local bare) origin"
  else bad "apt with TK_PUBLISH=1"; cat "$work/pl.log"; fi
  [ "$(git -C "$origin" rev-parse refs/heads/gh-pages:appcast.xml 2>/dev/null)" = "$feed_blob" ] \
    && ok "  ... appcast.xml on gh-pages kept as it was" || bad "  ... appcast.xml not kept"
  clean && ok "clone still clean after apt" || bad "clone dirty after apt"
else
  refused "all steps on macOS: apt refused with the dpkg hint, before anything runs" "apt step: no dpkg-deb. Run it on Linux" "$tag"
  [ ! -s "$FAKE_GH_LOG" ] && ok "  ... before gh is called" || bad "  ... gh called"
  sdmg=$(sha "$rel/Tunnelkeeper-$v-arm64.dmg")
  if pl "$tag" cask aur && grep -qF "+  sha256 \"$sdmg\"" "$work/pl.log" && grep -qF "+sha256sums_x86_64=('$s64')" "$work/pl.log" && clean; then
    ok "cask + aur dry run on macOS: diffs show the dmg and tarball sha256, files put back"
  else bad "cask + aur dry run on macOS"; cat "$work/pl.log"; fi
  # Second step fails after the first stamped the cask: both files put back.
  if FAKE_MAKEPKG_FAIL=1 TK_PUBLISH=1 pl "$tag" cask aur; then bad "cask stamped, then aur fails: passed"
  elif grep -qF 'cask.sh:' "$work/pl.log" && grep -qF 'makepkg stub: failing' "$work/pl.log" && clean && [ ! -e "$clone/packaging/aur/.SRCINFO" ]; then
    ok "cask stamped, then aur fails (TK_PUBLISH=1): fails, Casks + PKGBUILD put back, tree clean"
  else bad "cask stamped, then aur fails"; cat "$work/pl.log"; git -C "$clone" status --short; fi
fi

[ "$fails" = 0 ] || { echo "release_publish_local_test: $fails failed"; exit 1; }
echo "release_publish_local_test: all passed ($os)"
