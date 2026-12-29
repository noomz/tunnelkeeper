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
who=jdoe dotted=j.doe under=_jdoe re_tail='box\.tail0000\.ts'; re_tail+='\.net'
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
for d in .scratch .planning .archify .agents; do
  fresh; commit "$d/n.md" x n; expect fail "tracked $d" "$d: private folder" n.md
done
fresh; commit sub/.Codex/n.md x n; expect fail "nested agent folder, other case" "private folder" n.md
fresh; commit sub/.Agents/n.md x n; expect fail "nested .agents folder, other case" "private folder" n.md
fresh; commit .planning/private-site.md "see $home/notes" n
expect fail "private-folder blob finding hides filename" "a path (not shown):1" private-site.md
fresh; mkdir -p "$t/r/.agents"; printf 'cc -I%s/inc\n' "$home" >"$t/r/.agents/secret-client.md"
git -C "$t/r" add -f .agents/secret-client.md
got=ok; (cd "$t/r/.agents" && GIT_LITERAL_PATHSPECS=1 "$check") >"$t/out" 2>&1 || got=fail
if [ "$got" = fail ] && grep -qF -- "a path (not shown):1" "$t/out" && ! grep -qF -- "secret-client.md" "$t/out"; then
  echo "ok   staged file in private folder hides filename from subdirectory"
else
  echo "FAIL staged file in private folder hides filename from subdirectory: got $got"; sed 's/^/     /' "$t/out"; fails=1
fi
fresh; commit a.md "see $home/notes" n; expect fail "home directory" "a.md:1" jdoe
fresh; commit a.md "cc -I$home/work/deps -L/home/$who/lib" n; expect fail "home directory in compiler flags" "a.md:1" jdoe
fresh; commit a.md "cc -isystem$home/inc" n; expect fail "home directory in -isystem flag" "a.md:1" jdoe
fresh; commit a.md "https://example.com/users/$who https://example.com/-api/users/$who my-site/home/$who" n; expect ok "URL or subpath users/home is not a home directory" "public_tree_check: ok" ""
fresh; commit a.md "# via $dashed" n; expect fail "home directory written with dashes" "a.md:1" jdoe
fresh; commit a.md "# via /tmp/-Users-$dotted-Projects-app/in.txt" n; expect fail "dashed home directory, dot in the name" "a.md:1" j.doe
fresh; commit a.md "C:\\Users\\$who\\notes" n; expect fail "Windows home directory" "a.md:1" jdoe
fresh; commit a.json "{\"p\":\"\\/Users\\/$who\\/notes\"}" n; expect fail "JSON-escaped home directory" "a.json:1" jdoe
fresh; commit a.md "file:%2FUsers%2F$who%2Fnotes" n; expect fail "URL-encoded home directory" "a.md:1" jdoe
fresh; commit a.md "file:%2fUsers%2f$who%2fnotes" n; expect fail "URL-encoded in lower case" "a.md:1" jdoe
fresh; commit a.md "c:/users/$who/notes" n; expect fail "Windows home directory, lower case" "a.md:1" jdoe
fresh; commit a.md "/home/$under/notes" n; expect fail "user name with an underscore" "a.md:1" jdoe
fresh; commit a.md "gw $v4" n; expect fail "public IPv4" "public IPv4 address" "$v4"
fresh; commit a.md "gw $v4." n; expect fail "public IPv4 at the end of a sentence" "public IPv4 address" "$v4"
fresh; commit a.md "gw.$v4" n; expect fail "public IPv4 after a dot" "public IPv4 address" "$v4"
fresh; commit a.md "peer:$v6" n; expect fail "public IPv6 after a colon" "public IPv6 address" "$v6"
fresh; commit a.md "edge:$v6" n; expect fail "public IPv6 after a word that ends in a hex letter" "public IPv6 address" "$v6"
fresh; commit a.svg '<path d="M2 3c.5.5.4.4-1.5.6.7.8"/>' n; expect ok "SVG path numbers are no address" "public_tree_check: ok" ""
fresh; commit a.md "version 2.$v4" n; expect ok "longer dotted number is no address" "public_tree_check: ok" ""
fresh; commit a.md "gw $v6" n; expect fail "public IPv6" "public IPv6 address" "$v6"
fresh; commit a.md "ssh $tail" n; expect fail "tailnet host" "tailnet host name" "$tail"
fresh; commit a.md "ssh $re_tail" n; expect fail "tailnet host in a regex" "tailnet host name" tail0000
fresh; commit a.md x n; printf 'gw %s\n' "$v4" | iconv -t UTF-16 >"$t/r/w.txt"; git -C "$t/r" add w.txt; git -C "$t/r" commit -qm n
expect fail "UTF-16 text" "w.txt:1" "$v4"
fresh; printf 'ที่อยู่ของเกตเวย์ %s\n' "$v4" | iconv -f UTF-8 -t UTF-16 >"$t/r/th.txt"; git -C "$t/r" add th.txt; git -C "$t/r" commit -qm n
expect fail "UTF-16 text that is not English" "th.txt:1" "$v4"
fresh; printf 'gw %s\n\0' "$v4" >"$t/r/z.txt"; git -C "$t/r" add z.txt; git -C "$t/r" commit -qm n
expect fail "text with a NUL byte" "z.txt:1" "$v4"
fresh; printf 'บันทึกข้อผิดพลาดที่อยู่ที่ %s/work\n\0' "$home" >"$t/r/th-nul.txt"; git -C "$t/r" add th-nul.txt; git -C "$t/r" commit -qm n
expect fail "UTF-8 non-English text with a stray NUL byte" "th-nul.txt:1" jdoe
fresh; printf 'บันทึก\0-I%s/inc\n' "$home" >"$t/r/th-flag-nul.txt"; git -C "$t/r" add th-flag-nul.txt; git -C "$t/r" commit -qm n
expect fail "UTF-8 text with NUL before compiler flag" "th-flag-nul.txt:1" jdoe
fresh; commit a.md "ok" "built in $home/src"; expect fail "commit message" "commit message" jdoe
fresh; git -C "$t/r" tag -a -m "from $v4" v1; expect fail "tag message" "tag message" "$v4"
fresh; blob=$(printf 'x\n' | git -C "$t/r" hash-object -w --stdin)
sub=$(printf '100644 blob %s\tsecret.md\n' "$blob" | git -C "$t/r" mktree)
top=$(printf '100644 blob %s\t.keep\n040000 tree %s\t.scratch\n' "$blob" "$sub" | git -C "$t/r" mktree)
git -C "$t/r" tag tree-only "$top"
expect fail "private folder reachable only via tree tag with shared blob" ".scratch: private folder" secret.md
fresh; empty=$(git -C "$t/r" mktree </dev/null)
top=$(printf '040000 tree %s\t.agents\n' "$empty" | git -C "$t/r" mktree)
git -C "$t/r" tag empty-tree-only "$top"
expect fail "empty private folder reachable only via tree tag" ".agents: private folder" ""
mkdir -p "$t/r/sub"
got=ok; (cd "$t/r/sub" && "$check") >"$t/out" 2>&1 || got=fail
if [ "$got" = fail ] && grep -qF -- ".agents: private folder" "$t/out"; then
  echo "ok   tree tag scanned from a subdirectory"
else
  echo "FAIL tree tag scanned from a subdirectory: got $got"; sed 's/^/     /' "$t/out"; fails=1
fi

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
fresh; commit acme.md "gw $v4" n; expect fail "denied file name not printed with another finding" "public IPv4 address" acme --deny "$t/deny"
fresh; commit .scratch/acme.md x n; expect fail "denied file name in a private folder not printed" "private folder" acme --deny "$t/deny"
fresh; git -C "$t/r" branch fix/acme; expect fail "denied name in a branch name" "a ref name (not shown)" acme --deny "$t/deny"
fresh; git -C "$t/r" tag acme-1; expect fail "denied name in a tag name" "a ref name (not shown)" acme --deny "$t/deny"
fresh; printf '# nothing\n' >"$t/deny"; expect fail "empty deny list" "has no pattern" "" --deny "$t/deny"

fresh; commit a.md x n; git clone -q --depth 1 "file://$t/r" "$t/s"; rm -rf "$t/r"; mv "$t/s" "$t/r"
expect fail "shallow clone" "shallow clone" ""
fresh; got=ok; "$check" "$t/r/.git" >"$t/out" 2>&1 || got=fail
if [ "$got" = ok ] && grep -qF -- "public_tree_check: ok" "$t/out"; then
  echo "ok   .git directory argument works"
else
  echo "FAIL .git directory argument works: got $got"; sed 's/^/     /' "$t/out"; fails=1
fi
mkdir -p "$t/sp" "$t/sp "
git init -q "$t/sp"; git -C "$t/sp" commit -q --allow-empty -m first
git init -q "$t/sp "; git -C "$t/sp " commit -q --allow-empty -m first
printf 'see %s/notes\n' "$home" >"$t/sp /a.md"; git -C "$t/sp " add a.md
got=ok; "$check" "$t/sp " >"$t/out" 2>&1 || got=fail
if [ "$got" = fail ] && grep -qF -- "a.md:1" "$t/out"; then
  echo "ok   repository path with trailing space is preserved"
else
  echo "FAIL repository path with trailing space is preserved: got $got"; sed 's/^/     /' "$t/out"; fails=1
fi
fresh; git init -q "$t/r/inner"; git -C "$t/r/inner" commit -q --allow-empty -m inner
mkdir -p "$t/r/inner/sub"
printf 'see %s/path\n' "$home" >"$t/r/inner/a.md"
git -C "$t/r/inner" add a.md
got=ok; (cd "$t/r/inner/sub" && GIT_DIR=../.git GIT_WORK_TREE=.. "$check") >"$t/out" 2>&1 || got=fail
if [ "$got" = fail ] && grep -qF -- "a.md:1" "$t/out" && ! grep -qF -- "$who" "$t/out"; then
  echo "ok   relative GIT_DIR and GIT_WORK_TREE select nested repository"
else
  echo "FAIL relative GIT_DIR and GIT_WORK_TREE select nested repository: got $got"; sed 's/^/     /' "$t/out"; fails=1
fi

[ "$fails" -eq 0 ] && echo "public_tree_check_test: ok"
exit "$fails"
