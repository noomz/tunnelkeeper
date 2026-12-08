#!/usr/bin/env bash
# README + docs keep what SPEC requires of them (T40):
#   - the non-affiliation note with the three vendor names (§C.lic);
#   - the three "unverified" labels, verbatim (§C.test);
#   - every `tunnelkeeper <subcommand>` in a code span or code block exists in the built CLI (I.cli).
# Usage: ci/readme_check.sh            (builds the CLI; TK_BIN=<path> uses that binary instead)
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
readme=${TK_README:-README.md}
docs=("$readme")
if [ -z "${TK_README:-}" ]; then for f in docs/*.md; do docs+=("$f"); done; fi
fail=0
bad() { echo "readme_check: $*" >&2; fail=1; }

grep -qi 'not affiliated' "$readme" || bad "$readme: no non-affiliation note ('not affiliated')"
for s in 'Fortinet' 'Palo Alto Networks' 'OpenVPN Inc.' \
  'GP: tunnel unverified' 'Forti SSL: tunnel unverified' 'FortiGate IKEv2: unverified'; do
  grep -qF "$s" "$readme" || bad "$readme: missing '$s'"
done

bin=${TK_BIN:-}
if [ -z "$bin" ]; then
  cargo build -q --locked -p tunnelkeeper
  bin=${CARGO_TARGET_DIR:-target}/debug/tunnelkeeper
fi
[ -x "$bin" ] || { echo "readme_check: no CLI binary at $bin" >&2; exit 2; }

# Commands: inside `code spans`, and lines of fenced blocks that start with the program name.
cmds=$(
  {
    grep -ohE '`tunnelkeeper [a-z][a-z-]*( [a-z][a-z-]*)?' "${docs[@]}" | tr -d '`'
    awk '/^```/ { f = !f; next } f && $1 == "tunnelkeeper" && $2 ~ /^[a-z][a-z-]*$/ { print $1, $2, ($3 ~ /^[a-z][a-z-]*$/ ? $3 : "") }' "${docs[@]}"
  } | sed 's/ *$//' | LC_ALL=C sort -u
)
n=0
while read -r _ sub sub2; do
  [ -n "$sub" ] || continue
  n=$((n + 1))
  "$bin" "$sub" --help >/dev/null 2>&1 || { bad "docs name 'tunnelkeeper $sub', which the CLI does not have"; continue; }
  # A second word counts only under a command that has subcommands of its own.
  if [ -n "$sub2" ] && "$bin" "$sub" --help 2>/dev/null | grep -q '^Commands:'; then
    "$bin" "$sub" "$sub2" --help >/dev/null 2>&1 || bad "docs name 'tunnelkeeper $sub $sub2', which the CLI does not have"
  fi
done <<<"$cmds"
[ "$n" -gt 0 ] || bad "no tunnelkeeper command found in ${docs[*]} (pattern broken?)"

[ "$fail" = 0 ] || exit 1
echo "readme_check: ok ($n commands, ${#docs[@]} files)"
