# shellcheck shell=bash
# Sourced by packaging/macos/build.sh, packaging/release/licenses.sh and ci/sparkle_fetch_test.sh:
# Sparkle (SPEC §C.gui Auto-update, T62), the release tarball pinned here by version + sha256. The
# caller sets repo and defines log and die (die exits).
#
#   sparkle_dir   prints a new temp dir (the caller removes it) holding the unpacked, checked release:
#                 Sparkle.framework, bin/ (generate_keys, sign_update), LICENSE
#
# The tarball is kept in TK_SPARKLE_CACHE (default ~/.cache/tunnelkeeper-sparkle)/<version>/. Every run,
# cached or freshly downloaded, it must match sparkle_sha256; then it is unpacked afresh (nothing trusts
# an earlier unpacked tree) and its LICENSE must equal packaging/macos/sparkle/LICENSE, the copy
# THIRD-PARTY-LICENSES ships. New version: change both lines below (sha256 of the release's
# Sparkle-<version>.tar.xz), then copy its LICENSE over packaging/macos/sparkle/LICENSE.

sparkle_version=2.10.1
sparkle_sha256=1a856d2a9edb8e628de88121d7be04cf0e2167f8641650b78fca00b14244cf27

sparkle_sum() { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi; } # stdin

# sparkle_download <url> <file> (tests replace it).
sparkle_download() { curl -fsSL --retry 3 -o "$2" "$1"; }

sparkle_dir() {
  local name=Sparkle-$sparkle_version.tar.xz cache tgz got dir
  cache=${TK_SPARKLE_CACHE:-$HOME/.cache/tunnelkeeper-sparkle}/$sparkle_version
  tgz=$cache/$name
  if [ -f "$tgz" ]; then
    got=$(sparkle_sum <"$tgz" | cut -d' ' -f1)
    [ "$got" = "$sparkle_sha256" ] \
      || die "cached $tgz has sha256 $got, pinned $sparkle_sha256: changed after download? Delete $cache and run again"
  else
    mkdir -p "$cache"
    rm -f "$tgz.part"
    log "fetch Sparkle $sparkle_version"
    sparkle_download "https://github.com/sparkle-project/Sparkle/releases/download/$sparkle_version/$name" "$tgz.part" \
      || { rm -f "$tgz.part"; die "download of $name failed"; }
    got=$(sparkle_sum <"$tgz.part" | cut -d' ' -f1)
    [ "$got" = "$sparkle_sha256" ] || { rm -f "$tgz.part"; die "downloaded $name has sha256 $got, pinned $sparkle_sha256: refused"; }
    mv "$tgz.part" "$tgz"
  fi
  dir=$(mktemp -d)
  tar -xJf "$tgz" -C "$dir" || { rm -rf "$dir"; die "unpack $tgz"; }
  [ -d "$dir/Sparkle.framework" ] || { rm -rf "$dir"; die "no Sparkle.framework in $tgz"; }
  cmp -s "$dir/LICENSE" "${repo:?}/packaging/macos/sparkle/LICENSE" || {
    rm -rf "$dir"
    die "LICENSE in $name differs from packaging/macos/sparkle/LICENSE (shipped in THIRD-PARTY-LICENSES): copy the new one over it"
  }
  echo "$dir"
}
