# shellcheck shell=bash
# Sourced by packaging/linux/build.sh, packaging/macos/build.sh and ci/engines_pin_test.sh: the Engine
# bundle release engines-<hash> (SPEC §C.pkg), checked against its sha256 pinned in the repo (V12: the
# Daemon embeds the hashes of what this returns). The caller sets repo and defines log and die (die exits).
#
#   engines_bundle <pin file>   prints the unpacked bundle dir (SHA256SUMS, bin/<platform>/, ...)
#
# Release bundle: the tarball is kept in TK_ENGINES_CACHE (default ~/.cache/tunnelkeeper-engines)/<id>/.
# Every run, cached or freshly downloaded, it must match the pinned line for its id; then it is unpacked
# afresh (nothing trusts an earlier unpacked tree) and its own SHA256SUMS checked. No line for the id →
# die with the command that adds one. TK_ENGINES=<dir> returns that dir unchecked: refused unless
# TK_DEV_ENGINES=1, and the caller then says NOT FOR RELEASE on its last line.

engines_sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

# engines_download <id> <dir>: the release's <id>.tar.gz + <id>.tar.gz.sha256 into dir (tests replace it).
engines_download() {
  gh release download "$1" --dir "$2" -R "${GITHUB_REPOSITORY:-noomz/tunnelkeeper}" -p "$1.tar.gz" -p "$1.tar.gz.sha256"
}

engines_bundle() {
  local pin=$1 id cache tgz want got rel out
  if [ -n "${TK_ENGINES:-}" ]; then
    [ "${TK_DEV_ENGINES:-}" = 1 ] \
      || die "TK_ENGINES skips the pinned sha256 ($pin): dev builds only, set TK_DEV_ENGINES=1 too (output NOT FOR RELEASE)"
    log "WARNING: Engines from TK_ENGINES=$TK_ENGINES, not checked against $pin: NOT FOR RELEASE"
    echo "$TK_ENGINES"
    return
  fi
  [ -f "$pin" ] || die "no pin file $pin"
  id=engines-$("${repo:?}/engines/hash.sh") || die "engines/hash.sh failed"
  want=$(awk -v f="$id.tar.gz" '$1 !~ /^#/ && $2 == f { print $1 }' "$pin" | LC_ALL=C sort -u)
  case $want in
    "") die "$id has no pinned sha256 in $pin. Pin it, then commit the file: packaging/engines-pin.sh $id" ;;
    *[!0-9a-f]*) die "$pin: more than one sha256, or not lowercase hex, for $id.tar.gz" ;;
  esac
  [ "${#want}" = 64 ] || die "$pin: the sha256 for $id.tar.gz is not 64 hex digits"

  cache=${TK_ENGINES_CACHE:-$HOME/.cache/tunnelkeeper-engines}/$id
  tgz=$cache/$id.tar.gz
  if [ -f "$tgz" ]; then
    got=$(engines_sha256 <"$tgz" | cut -d' ' -f1)
    [ "$got" = "$want" ] \
      || die "cached $tgz has sha256 $got, pinned $want ($pin): changed after download? Delete $cache and run again"
  else
    rm -rf "$cache"
    mkdir -p "$cache"
    log "fetch $id"
    engines_download "$id" "$cache" || die "no release $id (engines/** changed? run the engines workflow)"
    got=$(engines_sha256 <"$tgz" | cut -d' ' -f1)
    [ "$got" = "$want" ] || { rm -f "$tgz"; die "downloaded $id.tar.gz has sha256 $got, pinned $want ($pin): refused"; }
    # The release's own .sha256 agrees too, or the release changed after it was pinned.
    rel=$(cut -d' ' -f1 <"$tgz.sha256")
    [ "$rel" = "$want" ] || { rm -f "$tgz"; die "release $id: its .sha256 says $rel, pinned $want ($pin): refused"; }
  fi
  rm -rf "${cache:?}/$id" "$cache/ok" # ok: marker of the older cache layout; nothing trusts it now
  tar -xzf "$tgz" -C "$cache" || die "unpack $tgz"
  [ -f "$cache/$id/SHA256SUMS" ] || die "no $id/SHA256SUMS in $tgz"
  out=$(cd "$cache/$id" && engines_sha256 --quiet -c SHA256SUMS 2>&1) || die "$id SHA256SUMS: $out"
  echo "$cache/$id"
}
