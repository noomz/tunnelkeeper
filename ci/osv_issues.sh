#!/usr/bin/env bash
# Turns a ci/osv_scan.sh report into GitHub issues (T37, SPEC §C.pkg Security): one issue per Engine source +
# pinned version with OSV hits. Prints a markdown summary on stdout (the workflow adds it to the job summary).
# Needs gh with GH_TOKEN and GH_REPO.
#
#   ci/osv_issues.sh <report.json> [--dry-run]   --dry-run: only list issues, print what would change
#
# Idempotent across weekly runs: the issue body ends with an id marker (<!-- osv-ids: ... -->).
#   no issue with the title     → create it
#   same ids as the marker      → nothing (no edit, no comment, no notification)
#   new ids                     → body updated, a comment names the new ids, a closed issue is reopened
# The version is in the title, so a pin bump that still has hits gets a new issue; the old one is closed by
# whoever ships the bump.
# shellcheck disable=SC2016  # markdown backticks and jq programs stay literal
set -euo pipefail
report=${1:?usage: ci/osv_issues.sh <report.json> [--dry-run]}
dry=0
case "${2:-}" in --dry-run) dry=1 ;; '') ;; *) echo "usage: ci/osv_issues.sh <report.json> [--dry-run]" >&2; exit 2 ;; esac
for t in jq gh; do command -v "$t" >/dev/null || { echo "osv_issues: needs $t" >&2; exit 2; }; done
jq -e '(.hits | type == "array") and (.clean | type == "array") and (.uncovered | type == "array")' "$report" >/dev/null ||
  { echo "osv_issues: $report is not an osv_scan.sh report" >&2; exit 1; }

title_of() { printf 'Engine advisories: %s %s (engines.lock)' "$1" "$2"; }

body_of() { # <hit json>
  jq -r '
    "OSV lists \(.vulns | length) advisories against `\(.name) \(.version)`, pinned in `engines/engines.lock`",
    "(OSV query: ecosystem GIT, `\(.repo)`, tag `\(.tag)`).",
    "",
    "The weekly scan (`.github/workflows/osv.yml`) does not check whether each one affects the bundled build",
    "(configure options, features the Engines use). SPEC §C.pkg: High/Critical CVE in a shipped Engine or dep →",
    "patch release within 7 days, best effort.",
    "",
    "| id | published | CVSS | summary |",
    "|---|---|---|---|",
    (.vulns[] | "| [\(.id)](https://osv.dev/vulnerability/\(.id)) | \(.published) | \(if .severity == "" then "-" else "`\(.severity)`" end) | \(.summary | gsub("\\|"; "\\|") | gsub("\n"; " ")) |"),
    "",
    "<!-- osv-ids: \([.vulns[].id] | join(" ")) -->"' <<<"$1"
}

echo "## OSV scan of engines/engines.lock"
echo
nhits=$(jq '.hits | length' "$report")
for ((i = 0; i < nhits; i++)); do
  hit=$(jq -c ".hits[$i]" "$report")
  name=$(jq -r .name <<<"$hit")
  version=$(jq -r .version <<<"$hit")
  ids=$(jq -r '[.vulns[].id] | sort | join(" ")' <<<"$hit")
  title=$(title_of "$name" "$version")
  found=$(gh issue list --state all --limit 100 --search "\"$title\" in:title" --json number,state,title,body |
    jq -c --arg t "$title" '[.[] | select(.title == $t)] | sort_by(.number) | last // empty')
  if [ -z "$found" ]; then
    action="new issue"
    if [ "$dry" = 0 ]; then
      url=$(gh issue create --title "$title" --body "$(body_of "$hit")")
      action="opened $url"
    fi
  else
    num=$(jq -r .number <<<"$found")
    state=$(jq -r .state <<<"$found")
    old=$(jq -r '.body' <<<"$found" | sed -n 's/.*<!-- osv-ids: \(.*\) -->.*/\1/p' | tail -1)
    new=$(comm -23 <(tr ' ' '\n' <<<"$ids" | grep . | sort -u) <(tr ' ' '\n' <<<"$old" | grep . | sort -u) | tr '\n' ' ' | sed 's/ $//')
    if [ -z "$new" ]; then
      action="#$num unchanged ($state)"
    else
      action="#$num: new $new"
      if [ "$dry" = 0 ]; then
        gh issue edit "$num" --body "$(body_of "$hit")" >/dev/null
        [ "$state" != CLOSED ] || { gh issue reopen "$num" >/dev/null; action="$action, reopened"; }
        printf -v msg 'New OSV advisories against `%s %s`: %s' "$name" "$version" "$new"
        gh issue comment "$num" --body "$msg" >/dev/null
      fi
    fi
  fi
  [ "$dry" = 0 ] || action="dry run: $action"
  echo "- **$name $version**: $(jq '.vulns | length' <<<"$hit") advisories ($ids) → $action"
done
[ "$nhits" != 0 ] || echo "- no OSV advisories for the covered sources"
jq -r '.clean[] | "- \(.name) \(.version): no OSV advisories"' "$report"
echo
echo "### Not scanned"
echo
jq -r '.uncovered[] | "- \(.name) \(.version): \(.reason)"' "$report"
