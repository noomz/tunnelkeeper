#!/usr/bin/env bash
# Weekly OSV scan over engines/engines.lock (T37, SPEC §C.pkg Security). Mapping: ci/osv_map.txt.
# Prints a JSON report on stdout for ci/osv_issues.sh:
#   {"hits":      [{name, version, repo, tag, vulns: [{id, summary, severity, published}]}],
#    "clean":     [{name, version}],
#    "uncovered": [{name, version, reason}]}
# Exit 0: scan done, hits or not. Exit 1: the scan cannot be trusted (lock row with no map line, map line
# with no lock row, pinned tag missing in the OSV repo, canary with 0 hits, OSV error). OSV answering 0 for a
# tag it does not know looks the same as "clean"; the canary and tag checks are what tell them apart.
#
#   ci/osv_scan.sh              scan (network: api.osv.dev, git ls-remote)
#   ci/osv_scan.sh --check-map  mapping vs lock only, no network
#
# Env: TK_OSV_LOCK, TK_OSV_MAP (default engines/engines.lock, ci/osv_map.txt).
#      TK_OSV_FIXTURES=<dir> (tests, offline): <dir>/tags lists "<repo> <tag>" per existing tag;
#      OSV replies from <dir>/osv/<repo basename>_<tag>[.<page token>].json (missing file = no vulns).
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
lock=${TK_OSV_LOCK:-$src/engines/engines.lock}
map=${TK_OSV_MAP:-$src/ci/osv_map.txt}
api=https://api.osv.dev
check_only=0
case "${1:-}" in
  --check-map) check_only=1 ;;
  '') ;;
  *) echo "usage: ci/osv_scan.sh [--check-map]" >&2; exit 2 ;;
esac
for t in jq curl git; do command -v "$t" >/dev/null || { echo "osv_scan: needs $t" >&2; exit 2; }; done

errors=0
err() { echo "osv_scan: $*" >&2; errors=$((errors + 1)); }

# "<name> <version>" per lock source.
sources=$(grep -v '^[[:space:]]*#' "$lock" | awk 'NF { print $1, $2 }')
[ -n "$sources" ] || { echo "osv_scan: no sources in $lock" >&2; exit 1; }
map_lines=$(grep -v '^[[:space:]]*#' "$map" | awk 'NF')

while read -r name _; do
  n=$(awk -v n="$name" '$2 == n' <<<"$map_lines" | grep -c . || true)
  [ "$n" = 1 ] || err "$name: $n lines in $(basename "$map") (need exactly 1: covered or uncovered)"
done <<<"$sources"
while read -r kind name _; do
  case "$kind" in covered | uncovered) ;; *) err "$(basename "$map"): unknown kind '$kind' for $name" ;; esac
  awk -v n="$name" '$1 == n { f = 1 } END { exit !f }' <<<"$sources" || err "$(basename "$map"): $name is not in $(basename "$lock") (stale line)"
done <<<"$map_lines"
[ "$errors" = 0 ] || { echo "osv_scan: mapping does not match the lock; nothing scanned" >&2; exit 1; }
[ "$check_only" = 0 ] || { echo "osv_scan: mapping matches $(basename "$lock") ($(grep -c . <<<"$sources") sources)" >&2; exit 0; }

tag_exists() { # <repo> <tag>
  if [ -n "${TK_OSV_FIXTURES:-}" ]; then grep -qxF "$1 $2" "$TK_OSV_FIXTURES/tags"
  else git ls-remote --exit-code --tags "$1" "refs/tags/$2" >/dev/null 2>&1; fi
}

osv_query() { # <repo> <tag>: every vuln OSV lists for that tag, as one JSON array
  local repo=$1 tag=$2 token='' page body f all='[]'
  while :; do
    if [ -n "${TK_OSV_FIXTURES:-}" ]; then
      f="$TK_OSV_FIXTURES/osv/$(basename "$repo")_$tag${token:+.$token}.json"
      if [ -f "$f" ]; then page=$(cat "$f"); else page='{}'; fi
    else
      body=$(jq -cn --arg r "$repo" --arg t "$tag" --arg p "$token" \
        '{package: {ecosystem: "GIT", name: $r}, version: $t} + (if $p == "" then {} else {page_token: $p} end)')
      page=$(curl -sS --retry 3 -m 60 -X POST -H 'Content-Type: application/json' -d "$body" "$api/v1/query") || {
        echo "osv_scan: OSV unreachable for $repo $tag" >&2; return 1; }
    fi
    jq -e 'type == "object" and (has("code") | not) and ((.vulns // []) | type == "array")' <<<"$page" >/dev/null 2>&1 || {
      echo "osv_scan: OSV error for $repo $tag: $(head -c 300 <<<"$page")" >&2; return 1; }
    all=$(jq -c --argjson a "$all" '$a + (.vulns // [])' <<<"$page")
    token=$(jq -r '.next_page_token // ""' <<<"$page")
    [ -n "$token" ] || break
  done
  printf '%s\n' "$all"
}

report='{"hits": [], "clean": [], "uncovered": []}'
while read -r name version; do
  line=$(awk -v n="$name" '$2 == n' <<<"$map_lines")
  kind=$(awk '{ print $1 }' <<<"$line")
  if [ "$kind" = uncovered ]; then
    reason=$(sed -E 's/^[[:space:]]*uncovered[[:space:]]+[^[:space:]]+[[:space:]]+//' <<<"$line")
    report=$(jq -c --arg n "$name" --arg v "$version" --arg r "$reason" '.uncovered += [{name: $n, version: $v, reason: $r}]' <<<"$report")
    continue
  fi
  read -r _ _ repo template canary <<<"$line"
  if [ -z "$repo" ] || [ -z "$template" ] || [ -z "$canary" ]; then err "$name: covered line needs repo, tag template, canary"; continue; fi
  tag=${template//\{v\}/$version}
  ctag=${template//\{v\}/$canary}
  if ! tag_exists "$repo" "$tag"; then
    err "$name $version: tag $tag not found in $repo (OSV cannot know it; fix ci/osv_map.txt or move $name to uncovered)"
    continue
  fi
  cvulns=$(osv_query "$repo" "$ctag") || { errors=$((errors + 1)); continue; }
  if [ "$(jq length <<<"$cvulns")" = 0 ]; then
    err "$name: canary $ctag in $repo has 0 OSV hits: mapping broke, a 0 for $tag would mean nothing"
    continue
  fi
  vulns=$(osv_query "$repo" "$tag") || { errors=$((errors + 1)); continue; }
  if [ "$(jq length <<<"$vulns")" = 0 ]; then
    report=$(jq -c --arg n "$name" --arg v "$version" '.clean += [{name: $n, version: $v}]' <<<"$report")
  else
    report=$(jq -c --arg n "$name" --arg v "$version" --arg r "$repo" --arg t "$tag" --argjson vs "$vulns" '
      .hits += [{name: $n, version: $v, repo: $r, tag: $t,
        vulns: ($vs | unique_by(.id) | map({id,
          summary: (.summary // ((.details // "") | split("\n")[0])),
          severity: ([.severity[]?.score] | join(" ")),
          published: ((.published // "")[:10])}))}]' <<<"$report")
  fi
done <<<"$sources"

[ "$errors" = 0 ] || { echo "osv_scan: $errors error(s); report withheld" >&2; exit 1; }
jq . <<<"$report"
