#!/usr/bin/env bash
# Writes the release's THIRD-PARTY-LICENSES (SPEC §C.pkg, §C.lic): every third-party Rust crate in
# tunnelkeeper + tunnelkeeper-gui for the release targets (cargo-about, packaging/release/about.toml +
# about.hbs, against Cargo.lock), then the Engine bundle's THIRD-PARTY-LICENSES.engines verbatim, then
# Sparkle's LICENSE (macOS app, T62) verbatim from packaging/macos/sparkle/LICENSE (packaging/macos/build.sh
# fails when it differs from the pinned tarball's).
#
#   packaging/release/licenses.sh <out-file> <engine-bundle-dir>
#   packaging/release/licenses.sh --cargo-about-version     prints the pinned cargo-about version
#
# Needs cargo-about at exactly the pinned version on PATH, installed with:
#   cargo install --locked "cargo-about@$(packaging/release/licenses.sh --cargo-about-version)" --features cli
# Fails (no <out-file> left) on: missing or empty fragment or Sparkle licence, cargo-about missing or another version, a
# crate whose licence is not accepted or not detected, or a listed crate set that fails either check:
#   required: every crate cargo tree -p tunnelkeeper -p tunnelkeeper-gui -e normal,build ships for each
#             release target, as resolved on this host (build-time deps follow the host: on macOS
#             tauri-build pulls swift-rs for every target, on Linux for none), is listed;
#   allowed:  every listed crate is in that tree for --target all (no test-only or dev-only crate).
# Workspace (path) crates are left out of both.
set -euo pipefail

cargo_about_version=0.9.3
# Release binaries: macOS arm64 .dmg, Linux amd64 + arm64 .deb/tarball.
targets="aarch64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu"
packages="tunnelkeeper tunnelkeeper-gui"

die() { echo "licenses: $*" >&2; exit 1; }

if [ "${1:-}" = --cargo-about-version ]; then echo "$cargo_about_version"; exit 0; fi
[ $# = 2 ] || die "usage: $0 <out-file> <engine-bundle-dir> | --cargo-about-version"
out=$1
frag=$2/THIRD-PARTY-LICENSES.engines
repo=$(cd "$(dirname "$0")/../.." && pwd)
here=$repo/packaging/release

# A stale file from an earlier run must never pass for this one.
rm -f "$out"
[ -s "$frag" ] || die "no Engine licence fragment $frag (or empty)"
sparkle_lic=$repo/packaging/macos/sparkle/LICENSE
[ -s "$sparkle_lic" ] || die "no Sparkle licence $sparkle_lic (or empty)"
# shellcheck source=packaging/macos/sparkle-fetch.sh
. "$repo/packaging/macos/sparkle-fetch.sh" # sparkle_version
command -v cargo-about >/dev/null 2>&1 || die "cargo-about not on PATH; install cargo-about $cargo_about_version (see header)"
got=$(cargo-about --version) || die "cargo-about --version failed"
[ "$got" = "cargo-about $cargo_about_version" ] || die "need cargo-about $cargo_about_version, found '$got'"

outdir=$(dirname "$out")
[ -d "$outdir" ] || die "no directory $outdir"
tmp=$(mktemp "$outdir/.THIRD-PARTY-LICENSES.XXXXXX")
work=$(mktemp -d)
trap 'rm -rf "$tmp" "$work"' EXIT

# --frozen below is offline (no licence files fetched from git: same input, same bytes), so the
# registry must hold every crate first.
cargo fetch --locked --manifest-path "$repo/Cargo.toml" >/dev/null 2>&1 || die "cargo fetch --locked failed"

target_args=()
for t in $targets; do target_args+=(--target "$t"); done
# --workspace: cargo-about has no -p, so it roots at every member; the allowed check below proves the
# test-only members (tunnelkeeper-l1/-l2) add no crate. --threshold = deny.toml confidence-threshold.
cargo-about generate --frozen --fail --threshold 0.93 --workspace \
  -m "$repo/Cargo.toml" -c "$here/about.toml" "${target_args[@]}" "$here/about.hbs" >"$tmp" \
  || die "cargo-about failed (a crate licence not accepted or not detected? see above)"

# Required and allowed sets (header). cargo tree resolves build-time deps for this host, so the
# per-target set differs between a macOS and a Linux runner; required <= listed <= allowed holds on both.
awk '/^crate: /{ print $2 " " $3 }' "$tmp" | LC_ALL=C sort -u >"$work/listed"
p_args=()
for p in $packages; do p_args+=(-p "$p"); done
tree() { # <target>...: name version of every non-workspace crate, sorted
  local t
  for t in "$@"; do
    cargo tree --frozen --manifest-path "$repo/Cargo.toml" "${p_args[@]}" --target "$t" -e normal,build \
      --prefix none -f '{p}' >>"$work/tree.raw" || die "cargo tree --target $t failed"
  done
  awk '!/\(\// && NF { sub(/^v/, "", $2); print $1 " " $2 }' "$work/tree.raw" | LC_ALL=C sort -u
  rm -f "$work/tree.raw"
}
# shellcheck disable=SC2086  # $targets: one word per target
tree $targets >"$work/required"
tree all >"$work/allowed"
[ -s "$work/listed" ] && [ -s "$work/required" ] && [ -s "$work/allowed" ] || die "no crates listed, or cargo tree listed none"
missing=$(LC_ALL=C comm -13 "$work/listed" "$work/required")
[ -z "$missing" ] || die "shipped by $packages but not listed: $missing"
extra=$(LC_ALL=C comm -23 "$work/listed" "$work/allowed")
[ -z "$extra" ] || die "listed but not reachable from $packages (test-only or dev deps?): $extra"

{
  printf '\n\n################################################################\n'
  printf 'Part 2: bundled Engines (THIRD-PARTY-LICENSES.engines from the Engine bundle, verbatim)\n'
  printf '################################################################\n\n'
  cat "$frag"
  printf '\n\n################################################################\n'
  printf 'Part 3: Sparkle %s (macOS app, Contents/Frameworks/Sparkle.framework; its LICENSE, verbatim)\n' "$sparkle_version"
  printf '################################################################\n\n'
  cat "$sparkle_lic"
} >>"$tmp"
chmod 644 "$tmp"
mv "$tmp" "$out"
echo "licenses: wrote $out ($(wc -l <"$work/listed" | tr -d ' ') crates)"
