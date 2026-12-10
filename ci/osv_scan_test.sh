#!/usr/bin/env bash
# Offline test of ci/osv_scan.sh + ci/osv_issues.sh (T37). OSV and git ls-remote replies come from fixtures
# (TK_OSV_FIXTURES), gh is a stub on PATH that keeps issues in a JSON file. Also checks that ci/osv_map.txt
# covers the real engines/engines.lock. No network.
#
#   ci/osv_scan_test.sh
# shellcheck disable=SC2016  # expected markdown and jq programs stay literal
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
scan=$src/ci/osv_scan.sh
issues=$src/ci/osv_issues.sh
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fails=0
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fails=$((fails + 1)); }

# Real mapping vs real lock.
if "$scan" --check-map 2>"$t/err"; then ok "osv_map.txt matches engines.lock"; else bad "osv_map.txt vs engines.lock: $(cat "$t/err")"; fi

# Fake lock: two covered sources, one uncovered.
cat >"$t/lock" <<'EOF'
# comment
alpha  1.2  all  https://example.invalid/alpha-1.2.tar.gz  00  -  COPYING  MIT
beta   3.0  all  https://example.invalid/beta-3.0.tar.gz   00  -  COPYING  MIT
gamma  0.1  linux https://example.invalid/gamma-0.1.tar.gz 00  -  COPYING  MIT
EOF
cat >"$t/map" <<'EOF'
# comment
covered   alpha https://git.invalid/alpha alpha-{v} 0.9
covered   beta  https://git.invalid/beta  v{v}      2.0
uncovered gamma no OSV data for gamma
EOF
fx=$t/fx
reset_fixtures() {
  rm -rf "$fx"
  mkdir -p "$fx/osv"
  printf '%s\n' "https://git.invalid/alpha alpha-1.2" "https://git.invalid/beta v3.0" >"$fx/tags"
  echo '{"vulns": [{"id": "CVE-0-1", "summary": "old alpha"}]}' >"$fx/osv/alpha_alpha-0.9.json"
  echo '{"vulns": [{"id": "CVE-0-2", "summary": "old beta"}]}' >"$fx/osv/beta_v2.0.json"
}
run_scan() { TK_OSV_LOCK=$t/lock TK_OSV_MAP=$t/map TK_OSV_FIXTURES=$fx "$scan" >"$t/report" 2>"$t/err"; }
expect_refused() { # <case> <stderr pattern>
  if run_scan; then bad "$1: scan passed"
  elif grep -q -- "$2" "$t/err"; then ok "$1: refused"
  else bad "$1: refused without '$2': $(cat "$t/err")"; fi
}

reset_fixtures
if run_scan && [ "$(jq -c '[.hits, [.clean[].name], [.uncovered[] | .name + ":" + .reason]]' "$t/report")" = '[[],["alpha","beta"],["gamma:no OSV data for gamma"]]' ]; then
  ok "no hits: covered sources clean, uncovered listed with reason"
else bad "no hits: $(cat "$t/report" "$t/err")"; fi

reset_fixtures
cat >"$fx/osv/alpha_alpha-1.2.json" <<'EOF'
{"vulns": [{"id": "CVE-9-1", "summary": "bad | pipe", "published": "2026-11-10T18:14:18Z",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}]}],
 "next_page_token": "p2"}
EOF
printf '%s\n' '{"vulns": [{"id": "CVE-9-2", "details": "first line\nsecond"}]}' >"$fx/osv/alpha_alpha-1.2.p2.json"
if run_scan && [ "$(jq -c '[(.hits[] | [.name, .tag, [.vulns[] | .id, .summary, .published, .severity]]), [.clean[].name]]' "$t/report")" = \
  '[["alpha","alpha-1.2",["CVE-9-1","bad | pipe","2026-11-10","CVSS:3.1/AV:N","CVE-9-2","first line","",""]],["beta"]]' ]; then
  ok "hit: both result pages in the report, beta clean"
else bad "hit: $(cat "$t/report" "$t/err")"; fi
cp "$t/report" "$t/report.hit"

reset_fixtures
rm "$fx/osv/beta_v2.0.json"
expect_refused "canary with 0 hits" "beta: canary v2.0"
reset_fixtures
grep -v beta "$fx/tags" >"$fx/tags.new" && mv "$fx/tags.new" "$fx/tags"
expect_refused "pinned tag missing in the OSV repo" "tag v3.0 not found"
reset_fixtures
echo '{"code": 3, "message": "Invalid query"}' >"$fx/osv/alpha_alpha-1.2.json"
expect_refused "OSV error reply" "OSV error for https://git.invalid/alpha"
reset_fixtures
echo 'delta 1.0 all https://example.invalid/d.tar.gz 00 - COPYING MIT' >>"$t/lock"
expect_refused "lock row with no map line" "delta: 0 lines"
sed -i.bak '/^delta/d' "$t/lock"
echo 'uncovered epsilon gone' >>"$t/map"
expect_refused "map line with no lock row" "epsilon is not in"
sed -i.bak '/epsilon/d' "$t/map"
echo 'uncovered alpha twice' >>"$t/map"
expect_refused "source mapped twice" "alpha: 2 lines"
sed -i.bak '/alpha twice/d' "$t/map"

# gh stub: issues in $t/gh/issues.json, every mutating call logged to $t/gh/calls.
mkdir -p "$t/bin" "$t/gh"
cat >"$t/bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
db=$GH_STUB/issues.json
[ "$1" = issue ] || { echo "gh stub: $*" >&2; exit 2; }
cmd=$2; shift 2
case "$cmd" in
  list) cat "$db" ;;
  create)
    while [ $# -gt 0 ]; do case "$1" in --title) title=$2; shift 2 ;; --body) body=$2; shift 2 ;; *) shift ;; esac; done
    n=$(( $(jq length "$db") + 1 ))
    jq --argjson n "$n" --arg t "$title" --arg b "$body" '. + [{number: $n, state: "OPEN", title: $t, body: $b}]' "$db" >"$db.new" && mv "$db.new" "$db"
    echo "create $n" >>"$GH_STUB/calls"; echo "https://github.invalid/issues/$n" ;;
  edit)
    n=$1; body=$3
    jq --argjson n "$n" --arg b "$body" 'map(if .number == $n then .body = $b else . end)' "$db" >"$db.new" && mv "$db.new" "$db"
    echo "edit $n" >>"$GH_STUB/calls" ;;
  reopen)
    jq --argjson n "$1" 'map(if .number == $n then .state = "OPEN" else . end)' "$db" >"$db.new" && mv "$db.new" "$db"
    echo "reopen $1" >>"$GH_STUB/calls" ;;
  comment) echo "comment $1 $3" >>"$GH_STUB/calls" ;;
  *) echo "gh stub: issue $cmd" >&2; exit 2 ;;
esac
EOF
chmod +x "$t/bin/gh"
echo '[]' >"$t/gh/issues.json"
: >"$t/gh/calls"
gh_run() { PATH=$t/bin:$PATH GH_STUB=$t/gh "$issues" "$@" >"$t/summary" 2>"$t/err"; }
calls() { tr '\n' ';' <"$t/gh/calls"; : >"$t/gh/calls"; }

title='Engine advisories: alpha 1.2 (engines.lock)'
if gh_run "$t/report.hit" --dry-run && [ "$(calls)" = '' ] && grep -q 'dry run: new issue' "$t/summary"; then ok "dry run: no issue written"
else bad "dry run: $(cat "$t/summary" "$t/err")"; fi

if gh_run "$t/report.hit" && [ "$(calls)" = 'create 1;' ] &&
  [ "$(jq -r '.[0].title' "$t/gh/issues.json")" = "$title" ] &&
  jq -r '.[0].body' "$t/gh/issues.json" | grep -qx '<!-- osv-ids: CVE-9-1 CVE-9-2 -->' &&
  jq -r '.[0].body' "$t/gh/issues.json" | grep -qF '| [CVE-9-1](https://osv.dev/vulnerability/CVE-9-1) | 2026-11-10 | `CVSS:3.1/AV:N` | bad \| pipe |' &&
  grep -q 'gamma 0.1: no OSV data for gamma' "$t/summary"; then
  ok "first hit: one issue opened with ids, table row escaped, uncovered in summary"
else bad "first hit: $(calls) $(cat "$t/gh/issues.json" "$t/summary" "$t/err")"; fi

if gh_run "$t/report.hit" && [ "$(calls)" = '' ] && grep -q '#1 unchanged (OPEN)' "$t/summary"; then ok "same ids next week: no write"
else bad "same ids next week: $(cat "$t/summary" "$t/err")"; fi

jq '.hits[0].vulns += [{"id": "CVE-9-3", "summary": "new", "severity": "", "published": "2026-12-01"}]' "$t/report.hit" >"$t/report.more"
jq 'map(.state = "CLOSED")' "$t/gh/issues.json" >"$t/gh/i.new" && mv "$t/gh/i.new" "$t/gh/issues.json"
if gh_run "$t/report.more" && [ "$(calls)" = 'edit 1;reopen 1;comment 1 New OSV advisories against `alpha 1.2`: CVE-9-3;' ] &&
  [ "$(jq length "$t/gh/issues.json")" = 1 ] && [ "$(jq -r '.[0].state' "$t/gh/issues.json")" = OPEN ] &&
  jq -r '.[0].body' "$t/gh/issues.json" | grep -qx '<!-- osv-ids: CVE-9-1 CVE-9-2 CVE-9-3 -->'; then
  ok "new id on a closed issue: body updated, reopened, comment names only the new id"
else bad "new id: $(cat "$t/gh/calls" "$t/gh/issues.json" "$t/summary" "$t/err")"; fi

if gh_run "$t/report.hit" && [ "$(calls)" = '' ]; then ok "fewer ids than the issue: no write"
else bad "fewer ids: $(cat "$t/summary" "$t/err")"; fi

jq '.hits = []' "$t/report.hit" >"$t/report.clean"
if gh_run "$t/report.clean" && [ "$(calls)" = '' ] && grep -q 'no OSV advisories for the covered sources' "$t/summary" &&
  grep -q 'gamma 0.1: no OSV data for gamma' "$t/summary"; then ok "no hits: no gh write, summary lists not-scanned sources"
else bad "no hits: $(cat "$t/summary" "$t/err")"; fi

echo '{"hits": []}' >"$t/bad.json"
if gh_run "$t/bad.json"; then bad "malformed report accepted"; else ok "malformed report refused"; fi

[ "$fails" = 0 ] || { echo "osv_scan_test: $fails failure(s)" >&2; exit 1; }
echo "osv_scan_test: all passed"
