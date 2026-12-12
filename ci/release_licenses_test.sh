#!/usr/bin/env bash
# Test of packaging/release/licenses.sh (T36, SPEC §C.pkg, §C.lic): THIRD-PARTY-LICENSES lists every
# third-party crate that ships in tunnelkeeper + tunnelkeeper-gui and nothing else, carries the Engine
# fragment and Sparkle's LICENSE (T62) verbatim, is byte-identical across runs, and fails closed. Fake Engine bundle; needs the
# pinned cargo-about on PATH (the workflow installs it) and fails when it is absent. macOS + Linux.
#
#   ci/release_licenses_test.sh
# shellcheck disable=SC2015  # "cmd && ok || bad": ok never fails
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
lic=$repo/packaging/release/licenses.sh
pinned=$("$lic" --cargo-about-version)
command -v cargo-about >/dev/null 2>&1 || {
  echo "release_licenses_test: cargo-about not on PATH; install it:" >&2
  echo "  cargo install --locked cargo-about@$pinned --features cli" >&2
  exit 1
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

# Fake fragment: shell and markup characters, no trailing newline, so "verbatim" means the bytes.
mkdir -p "$work/bundle"
# shellcheck disable=SC2016  # $HOME and backticks are meant literally
printf 'Third-party licences: fake Engines\n<openvpn> & "openssl" $HOME `x` \\n\n\tGPL-2.0 text\nlast line' \
  >"$work/bundle/THIRD-PARTY-LICENSES.engines"
frag=$work/bundle/THIRD-PARTY-LICENSES.engines

[ "$(cargo-about --version)" = "cargo-about $pinned" ] && ok "cargo-about on PATH is the pinned $pinned" \
  || bad "cargo-about on PATH is the pinned $pinned (found '$(cargo-about --version)')"

out=$work/out1/THIRD-PARTY-LICENSES
mkdir -p "$work/out1" "$work/out2"
"$lic" "$out" "$work/bundle" >"$work/run1.log" 2>&1 && [ -s "$out" ] && ok "licenses.sh exit 0, file written" \
  || { cat "$work/run1.log"; bad "licenses.sh exit 0, file written"; echo "release_licenses_test: FAILED"; exit 1; }

# Crate sets, independently of cargo-about: cargo tree of both packages, normal + build edges (dev never
# ships), path (workspace) packages dropped. cargo tree resolves build-time deps for this host (on macOS
# tauri-build pulls swift-rs for every target, on Linux for none), so the check is two-sided:
# shipped from this host for the release targets <= listed <= reachable on any platform.
tree() { # <target>...: name version of every non-workspace crate
  local t
  for t in "$@"; do
    cargo tree --locked --manifest-path "$repo/Cargo.toml" -p tunnelkeeper -p tunnelkeeper-gui --target "$t" \
      -e normal,build --prefix none -f '{p}'
  done | awk '!/\(\// && NF { sub(/^v/, "", $2); print $1 " " $2 }' | LC_ALL=C sort -u
}
tree aarch64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu >"$work/shipped"
tree all >"$work/reachable"
awk '/^crate: /{ print $2 " " $3 }' "$out" | LC_ALL=C sort -u >"$work/listed"
n=$(wc -l <"$work/shipped" | tr -d ' ')
[ "$n" -gt 100 ] && ok "cargo tree lists $n shipped crates" || bad "cargo tree lists $n shipped crates"
missing=$(LC_ALL=C comm -13 "$work/listed" "$work/shipped")
extra=$(LC_ALL=C comm -23 "$work/listed" "$work/reachable")
[ -z "$missing" ] && ok "every shipped crate listed with its version" || bad "shipped crates not listed: $missing"
[ -z "$extra" ] && ok "no crate listed that does not ship (tunnelkeeper-l1/-l2, dev deps)" || bad "listed, not shipped: $extra"
grep -q '^crate: tunnelkeeper' "$out" && bad "own workspace crates not listed" || ok "own workspace crates not listed"

# Every crate is covered by a licence text, every line has a licence and a repository field.
awk '/^Used by:/{u=1; next} /^-----/{u=0} u && /^  - /{ print $2 " " $3 }' "$out" | LC_ALL=C sort -u >"$work/covered"
cmp -s "$work/listed" "$work/covered" && ok "every listed crate has a licence text" \
  || bad "crates without a licence text: $(LC_ALL=C comm -23 "$work/listed" "$work/covered")"
awk -F' [|] ' '/^crate: / && (NF != 3 || $2 == "" || $3 == "") { print; e=1 } END { exit e }' "$out" >"$work/badlines" \
  && ok "every crate line: name version | licence | repository" || bad "malformed crate lines: $(head -3 "$work/badlines")"
grep -q -E '&(lt|gt|amp|quot);|&#x' "$out" && bad "licence texts not HTML-escaped" || ok "licence texts not HTML-escaped"
grep -q -e "$HOME" -e '.cargo/registry' "$out" && bad "no local paths in output" || ok "no local paths in output"

# Part 2 (fragment, no trailing newline) ends 3 lines above the Part 3 heading: "", "####", heading.
p3=$(grep -n '^Part 3: Sparkle ' "$out" | cut -d: -f1 || true)
size=$(wc -c <"$frag" | tr -d ' ')
[ -n "$p3" ] && head -n "$((p3 - 3))" "$out" | tail -c "$((size + 1))" | cmp -s - <(cat "$frag"; echo) \
  && ok "Engine fragment appended verbatim, before Sparkle" || bad "Engine fragment appended verbatim, before Sparkle"
grep -q '^Part 2: bundled Engines' "$out" && ok "Engine part has a heading" || bad "Engine part has a heading"
sparkle=$repo/packaging/macos/sparkle/LICENSE
tail -c "$(wc -c <"$sparkle" | tr -d ' ')" "$out" | cmp -s - "$sparkle" \
  && ok "Sparkle LICENSE appended verbatim, last" || bad "Sparkle LICENSE appended verbatim, last"
# shellcheck source=packaging/macos/sparkle-fetch.sh
v=$(. "$repo/packaging/macos/sparkle-fetch.sh" && echo "$sparkle_version")
grep -q "^Part 3: Sparkle $v (macOS app" "$out" && ok "Sparkle part names the pinned version $v" || bad "Sparkle part names version $v"

"$lic" "$work/out2/THIRD-PARTY-LICENSES" "$work/bundle" >/dev/null 2>&1 \
  && cmp -s "$out" "$work/out2/THIRD-PARTY-LICENSES" && ok "two runs byte-identical" || bad "two runs byte-identical"

# Fail closed: each case leaves no output file, not even a stale one from an earlier run.
fails_no_file() { # <name> <reason> <bundle> [env assignment]: licenses.sh fails with reason, no file left
  local name=$1 why=$2 b=$3 o=$work/neg/THIRD-PARTY-LICENSES
  mkdir -p "$work/neg"
  echo stale >"$o"
  shift 3
  if env "$@" "$lic" "$o" "$b" >"$work/neg.log" 2>&1; then bad "$name fails"; return; fi
  grep -q "$why" "$work/neg.log" || { cat "$work/neg.log"; bad "$name fails with '$why'"; return; }
  [ ! -e "$o" ] && [ -z "$(ls -A "$work/neg")" ] && ok "$name fails, no file left" || bad "$name fails, no file left"
}
mkdir -p "$work/nofrag" "$work/emptyfrag"
: >"$work/emptyfrag/THIRD-PARTY-LICENSES.engines"
fails_no_file "missing fragment" "no Engine licence fragment" "$work/nofrag"
fails_no_file "empty fragment" "no Engine licence fragment" "$work/emptyfrag"
mkdir -p "$work/fakebin"
printf '#!/bin/sh\necho "cargo-about 0.0.1"\n' >"$work/fakebin/cargo-about"
chmod +x "$work/fakebin/cargo-about"
fails_no_file "cargo-about other than $pinned" "need cargo-about $pinned, found 'cargo-about 0.0.1'" "$work/bundle" "PATH=$work/fakebin:$PATH"
fails_no_file "cargo-about absent" "cargo-about not on PATH" "$work/bundle" "PATH=/usr/bin:/bin"

# Both crate-set checks in licenses.sh fail closed: a wrapper around the real cargo-about drops a
# shipped crate (serde) from, or adds an unshipped crate to, the generated list.
real_about=$(command -v cargo-about)
for m in drop add; do
  mkdir -p "$work/wrap-$m"
  case $m in
    drop) filter="grep -v '^crate: serde '" ;;
    add) filter="awk '{ print } /^crate: adler2 /{ print \"crate: not-shipped 9.9.9 | MIT | none\" }'" ;;
  esac
  # shellcheck disable=SC2016  # $1 and $@ belong to the wrapper script
  printf '#!/bin/sh\nif [ "$1" = generate ]; then "%s" "$@" | %s; else exec "%s" "$@"; fi\n' \
    "$real_about" "$filter" "$real_about" >"$work/wrap-$m/cargo-about"
  chmod +x "$work/wrap-$m/cargo-about"
done
fails_no_file "shipped crate missing from the list" "shipped by tunnelkeeper tunnelkeeper-gui but not listed: serde " \
  "$work/bundle" "PATH=$work/wrap-drop:$PATH"
fails_no_file "unshipped crate in the list" "listed but not reachable .*not-shipped 9.9.9" \
  "$work/bundle" "PATH=$work/wrap-add:$PATH"

# about.toml accepted = deny.toml allow (SPEC §C.lic), order aside.
toml_list() { # <file> <key>: the quoted strings of a multi-line "key = [" array, sorted
  awk -v k="$2" '$1 == k && $2 == "=" && $3 == "[" { f = 1; next } f && /^\]/ { exit }
    f && match($0, /"[^"]*"/) { print substr($0, RSTART + 1, RLENGTH - 2) }' "$1" | LC_ALL=C sort
}
same_licences() { # <about.toml>: its accepted list equals deny.toml's allow list, and neither is empty
  local a d
  a=$(toml_list "$1" accepted)
  d=$(toml_list "$repo/deny.toml" allow)
  [ -n "$d" ] && [ "$a" = "$d" ]
}
same_licences "$repo/packaging/release/about.toml" && ok "about.toml accepted = deny.toml allow" \
  || bad "about.toml accepted = deny.toml allow"
grep -v '^    "MPL-2.0",$' "$repo/packaging/release/about.toml" >"$work/about-short.toml"
cmp -s "$work/about-short.toml" "$repo/packaging/release/about.toml" && bad "control: MPL-2.0 line removed" || true
same_licences "$work/about-short.toml" && bad "accepted list differing from deny.toml detected" \
  || ok "accepted list differing from deny.toml detected"

# The pinned cargo-about refuses a crate whose licence is not accepted (licenses.sh relies on it):
# same flags as licenses.sh, MIT dropped from accepted.
grep -v '^    "MIT",$' "$repo/packaging/release/about.toml" >"$work/about-nomit.toml"
if cargo-about generate --frozen --fail --threshold 0.93 --workspace -m "$repo/Cargo.toml" -c "$work/about-nomit.toml" \
  --target x86_64-unknown-linux-gnu "$repo/packaging/release/about.hbs" >"$work/nomit.out" 2>"$work/nomit.log"; then
  bad "unaccepted licence makes cargo-about fail"
else
  grep -q 'failed to satisfy license requirements' "$work/nomit.log" && ok "unaccepted licence makes cargo-about fail" \
    || { tail -5 "$work/nomit.log"; bad "unaccepted licence makes cargo-about fail (reason)"; }
fi

[ "$fail" = 0 ] && echo "release_licenses_test: all passed" || { echo "release_licenses_test: FAILED"; exit 1; }
