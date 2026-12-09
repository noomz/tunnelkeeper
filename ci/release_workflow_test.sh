#!/usr/bin/env bash
# Test of .github/workflows/release.yml (T36): finalize publishes only when dispatched with dry_run=false.
# A published release is immutable and locks its tag for good; a dry run leaves a draft that can be deleted.
# Needs mikefarah yq v4 (preinstalled on hosted ubuntu-24.04). Runs the check on the real file, then on
# copies that break the guard, which must fail.
#
#   ci/release_workflow_test.sh
# shellcheck disable=SC2016  # yq programs and ${{ }} expressions stay literal
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
wf=$src/.github/workflows/release.yml
command -v yq >/dev/null || { echo "release_workflow_test: needs yq (mikefarah, v4)" >&2; exit 2; }
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fails=0
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fails=$((fails + 1)); }

# Prints why <file> lets finalize publish without dry_run=false; nothing when it is guarded.
problems() {
  local f=$1
  [ "$(yq '.on.workflow_dispatch.inputs.dry_run.type' "$f")" = boolean ] || echo "dry_run input is not a boolean"
  [ "$(yq '.on.workflow_dispatch.inputs.dry_run.default' "$f")" = true ] || echo "dry_run does not default to true"
  # Every step in every job that can turn a draft into a release.
  local hits
  hits=$(yq -r '.jobs | to_entries[] | .key as $j | .value.steps[] | select((.run // "") | test("--draft=false|--draft false|draft=false")) | $j + "/" + (.name // "?") + "\t" + (.if // "")' "$f")
  [ -n "$hits" ] || echo "no step publishes the draft"
  [ "$(printf '%s\n' "$hits" | grep -c .)" -le 1 ] || echo "more than one step publishes: $(printf '%s' "$hits" | cut -f1 | tr '\n' ' ')"
  printf '%s\n' "$hits" | while IFS=$'\t' read -r step cond; do
    [ -n "$step" ] || continue
    [ "$step" = finalize/publish ] || echo "$step publishes (only finalize/publish may)"
    [ "$cond" = '${{ !inputs.dry_run }}' ] || echo "$step publishes without if: \${{ !inputs.dry_run }} (has: '${cond}')"
  done
  # Publishing is the last step: nothing after it can change the release it just locked.
  [ "$(yq -r '.jobs.finalize.steps[-1].name' "$f")" = publish ] || echo "publish is not finalize's last step"
}

out=$(problems "$wf")
if [ -z "$out" ]; then ok "release.yml: finalize publishes only with dry_run=false (default true)"; else bad "release.yml: $out"; fi

mutant() { # <name> <yq expression>: a broken copy must be refused
  yq "$2" "$wf" >"$t/$1.yml"
  if [ -n "$(problems "$t/$1.yml")" ]; then ok "refused: $1"; else bad "not refused: $1"; fi
}
mutant no-guard '(.jobs.finalize.steps[] | select(.name == "publish")) |= del(.if)'
mutant guard-inverted '(.jobs.finalize.steps[] | select(.name == "publish") | .if) = "${{ inputs.dry_run }}"'
mutant default-publish '.on.workflow_dispatch.inputs.dry_run.default = false'
mutant string-input '.on.workflow_dispatch.inputs.dry_run.type = "string"'
mutant second-publisher '(.jobs.finalize.steps[] | select(.name == "upload_sha256sums") | .run) += "gh release edit \"$TAG\" --draft=false\n"'
mutant publish-not-last '.jobs.finalize.steps += [{"name": "after", "run": "true"}]'

[ "$fails" = 0 ] || { echo "release_workflow_test: $fails failure(s)" >&2; exit 1; }
echo "release_workflow_test: all passed"
