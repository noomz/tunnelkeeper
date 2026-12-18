#!/usr/bin/env bash
# V30: ci/invariant_xref.sh accepts a good tree and rejects each bad shape.
# shellcheck disable=SC2016 # literal backticks
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0

# A tree with tests at L0, L1 and L2, a plain fn, an odd ignore, a CI step and a checklist.
new_tree() {
  mkdir -p "$work/t/crates/a/src" "$work/t/.github/workflows" "$work/t/docs/sub"
  cat > "$work/t/crates/a/src/lib.rs" <<'RS'
fn plain_fn() {}
// #[test]
// fn commented_out() {}
#[test]
fn unit_test() {}
/// Doc.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "L1: root"]
async fn multi_level() {}
#[cfg(unix)]
#[test]
fn multi_level() {}
#[tokio::test]
#[ignore = "L2: root"]
async fn l2_only() {}
#[tokio::test]
#[ignore = "L2: root, local"]
async fn l2_local() {}
#[test]
#[ignore = "L2: root, locally"]
fn l2_odd() {}
#[test]
#[ignore = "touches the keychain"]
fn odd_ignore() {}
RS
  cat > "$work/t/.github/workflows/pr.yml" <<'YML'
    steps:
      - name: ci_step
      # - name: commented_step
YML
  printf '# GUI checklist\n\n- [ ] Menu check: open it\n\nProse about Other check.\n' > "$work/t/docs/sub/gui.md"
}

# spec_with <V1 text> [V2 line]: the rest of the spec is valid.
spec_with() {
  local v2='- V2: rule. test: `unit_test` (L0).'
  {
    printf '# s\n\n## §V — invariants\n\nIntro names each test.\n\n'
    printf -- '- V1: rule. %s\n' "$1"
    printf '%s\n' "${2:-$v2}"
    printf '\n## §T — tasks\n\n| id | status | task | cites |\n|---|---|---|---|\n'
    printf '| T1 | . | open | V1,I.ci |\n| T2 | x | done | V1 |\n| T3 | ~ | other | V11,V2 |\n'
  } > "$work/t/SPEC.md"
}

accepts() { # <what>
  if ! "$here/invariant_xref.sh" "$work/t" > "$work/out" 2>&1; then
    echo "invariant_xref_test: FAIL. rejected: $1" >&2
    cat "$work/out" >&2
    fail=1
  fi
}
rejects() { # <what> <expected message part>
  if "$here/invariant_xref.sh" "$work/t" > "$work/out" 2>&1; then
    echo "invariant_xref_test: FAIL. accepted: $1" >&2
    fail=1
  elif ! grep -qF -- "$2" "$work/out"; then
    echo "invariant_xref_test: FAIL. $1: wrong message, wanted: $2" >&2
    cat "$work/out" >&2
    fail=1
  fi
}
good() { spec_with "$1"; accepts "$1"; }
bad() { spec_with "$1"; rejects "$1" "$2"; }

new_tree
good 'test: `unit_test` (L0).'
good 'test: `multi_level` (L0 + L1: text, `unrelated_name` in it).'
good 'test: `l2_only` (L2).'
good 'test: `l2_local` (L2 local, bridged guest).'
good 'test: `ci_step` (CI) + `unit_test`.'
good 'test: GUI checklist "Menu check" (L4) + `unit_test` (L0).'
good 'test: `missing` (L0; pending T1).'
good 'test: `multi_level` (L0 + L1 + L2; pending T1).'
good 'test: checklist "Absent" (L4; pending T1).'

bad 'no mapping here.' 'V1: no test: part'
bad 'test: to be written.' 'names nothing'
bad 'test: `missing` (L0).' 'V1: missing: no L0 test'
bad 'test: `missing`.' 'no test fn or CI step'
bad 'test: `plain_fn` (L0).' 'no L0 test'
bad 'test: `plain_fn`.' 'no test fn or CI step'
bad 'test: `commented_out`.' 'no test fn or CI step'
bad 'test: `commented_step`.' 'no test fn or CI step'
bad 'test: `odd_ignore` (L0).' 'no L0 test'
bad 'test: `l2_odd` (L2).' 'no L2 test'
bad 'test: `multi_level` (L0 + L1 + L2).' 'no L2 test'
bad 'test: `unit_test` (L0) + `missing` (L1).' 'missing: no L1 test'
bad 'test: `unit_test` (L0) + L1 by hand.' 'level outside parentheses'
bad 'test: checklist "Other check" (L4).' 'no heading or checklist line'
bad 'test: `missing` (L0; pending T2).' 'but T2 is done'
bad 'test: `missing` (L0; pending T9).' 'no such §T row'
bad 'test: `missing` (L0; pending T3).' 'does not cite V1'
bad 'test: `unit_test` (L0; pending T1).' 'remove "pending T1"'
bad 'test: checklist "Menu check" (L4; pending T1).' 'remove "pending T1"'

spec_with 'test: `unit_test` (L0).' '- V1: again. test: `unit_test` (L0).'
rejects 'duplicate id' 'expected V2, found V1'
spec_with 'test: `unit_test` (L0).' '- V3: gap. test: `unit_test` (L0).'
rejects 'numbering gap' 'expected V2, found V3'
spec_with 'test: `unit_test` (L0).' '- v2 no colon'
rejects 'malformed line' 'malformed §V line'

printf '# s\n' > "$work/t/SPEC.md"
rejects 'no invariants' 'no §V lines found'

[ "$fail" -eq 0 ] && echo "invariant_xref_test: ok"
exit "$fail"
