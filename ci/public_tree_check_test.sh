#!/usr/bin/env bash
# Tests ci/public_tree_check.py (V54) on throwaway repositories: each kind of private detail fails, also when
# a later commit removed it, and the report never repeats the detail. Offline.
#
#   ci/public_tree_check_test.sh
set -euo pipefail
check=$(cd "$(dirname "$0")" && pwd)/public_tree_check.py
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fails=0
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid

# Assembled here so that this file passes the check itself.
home=/Users/; home+=jdoe
dashed=/tmp/-Users-; dashed+=jdoe-Projects-app/in.txt
v4=100.; v4+=64.7.9
v6=2a01:; v6+=4f8::17
tail=box.tail0000; tail+=.ts.net

fresh() {
  rm -rf "$t/r"
  git init -q "$t/r"
  commit README.md "gw 192.0.2.1, lan 10.0.0.1, dns 1.1.1.1, v6 2001:db8::1, /Users/x/a, /home/runner/w" first
}
commit() { # <path> <content> <message>
  mkdir -p "$t/r/$(dirname "$1")"
  printf '%s\n' "$2" >"$t/r/$1"
  git -C "$t/r" add -f -- "$1"
  git -C "$t/r" commit -qm "$3"
}
expect() { # <ok|fail> <name> <report must hold> <report must not hold> [args...]
  local want=$1 name=$2 has=$3 hides=$4 got=ok; shift 4
  "$check" "$@" "$t/r" >"$t/out" 2>&1 || got=fail
  if [ "$got" = "$want" ] && grep -qF -- "$has" "$t/out" && { [ -z "$hides" ] || ! grep -qF -- "$hides" "$t/out"; }; then
    echo "ok   $name"
  else
    echo "FAIL $name: want $want, got $got"; sed 's/^/     /' "$t/out"; fails=1
  fi
}

fresh; expect ok "placeholders and documentation addresses" "public_tree_check: ok" ""
for d in .scratch .planning .archify; do
  fresh; commit "$d/n.md" x n; expect fail "tracked $d" "$d/n.md: private folder" ""
done
fresh; commit sub/.scratch/n.md x n; expect fail "nested scratch folder" "private folder" ""
fresh; commit a.md "see $home/notes" n; expect fail "home directory" "a.md:1" jdoe
fresh; commit a.md "# via $dashed" n; expect fail "home directory written with dashes" "a.md:1" jdoe
fresh; commit a.md "gw $v4" n; expect fail "public IPv4" "public IPv4 address" "$v4"
fresh; commit a.md "gw $v4." n; expect fail "public IPv4 at the end of a sentence" "public IPv4 address" "$v4"
fresh; commit a.md "gw $v6" n; expect fail "public IPv6" "public IPv6 address" "$v6"
fresh; commit a.md "ssh $tail" n; expect fail "tailnet host" "tailnet host name" "$tail"
fresh; commit a.md "ok" "built in $home/src"; expect fail "commit message" "commit message" jdoe
fresh; git -C "$t/r" tag -a -m "from $v4" v1; expect fail "tag message" "tag message" "$v4"

fresh; commit a.md "gw $v4" n; commit a.md "gw 192.0.2.1" n
expect fail "removed by a later commit" "a.md:1" "$v4"
fresh; commit .scratch/n.md x n; git -C "$t/r" rm -q .scratch/n.md; git -C "$t/r" commit -qm n
expect fail "scratch folder removed by a later commit" "private folder" ""
fresh; git -C "$t/r" checkout -q -b side; commit a.md "gw $v4" n; git -C "$t/r" checkout -q -
expect fail "only on another branch" "a.md:1" "$v4"
fresh; printf 'gw %s\n' "$v4" >"$t/r/a.md"; git -C "$t/r" add a.md
expect fail "staged, not committed" "a.md:1" "$v4"
fresh; commit a.md "gw $v4" n; git -C "$t/r" checkout -q --detach; git -C "$t/r" branch -qD "$(git -C "$t/r" for-each-ref --format='%(refname:short)' refs/heads)"
expect fail "detached HEAD without a branch" "a.md:1" "$v4"

printf '# names\n\nacme\n' >"$t/deny"
fresh; commit a.md "The ACME gateway" n
expect ok "name without a deny list" "public_tree_check: ok" ""
expect fail "name on the deny list" "deny list line 3" ACME --deny "$t/deny"
fresh; commit acme/a.md x n; expect fail "denied name in a path" "a path (not shown)" acme --deny "$t/deny"
fresh; printf '# nothing\n' >"$t/deny"; expect fail "empty deny list" "has no pattern" "" --deny "$t/deny"

fresh; commit a.md x n; git clone -q --depth 1 "file://$t/r" "$t/s"; rm -rf "$t/r"; mv "$t/s" "$t/r"
expect fail "shallow clone" "shallow clone" ""

[ "$fails" -eq 0 ] && echo "public_tree_check_test: ok"
exit "$fails"
