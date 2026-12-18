#!/usr/bin/env bash
# V30: every §V id in SPEC.md maps to a named test or checklist item that
# exists, at every level its line names. Grammar: SPEC §V intro.
# shellcheck disable=SC2016 # awk programs
# Usage: ci/invariant_xref.sh [root]   (root holds SPEC.md, crates/, .github/workflows/, docs/)
set -euo pipefail

root=${1:-$(cd "$(dirname "$0")/.." && pwd)}
spec=$root/SPEC.md
[ -f "$spec" ] || { echo "invariant_xref: FAIL. no $spec" >&2; exit 2; }

find_files() { # <dir> <name pattern>
  [ -d "$root/$1" ] || return 0
  find "$root/$1" -name target -prune -o -type f -name "$2" -print0
}

# "test <name> <level>": fns with a test attribute. No #[ignore] = L0; the
# labels "L1: root" / "L2: root" = L1 / L2 ("L2: root, local" = L2 run only by
# ci/l2/local.sh); any other ignore = no level.
rust_tests() {
  find_files crates '*.rs' | xargs -0 awk '
    FNR == 1 { test = 0; lvl = "L0" }
    /^[ \t]*\/\// || /^[ \t]*$/ { next }
    /^[ \t]*#\[/ {
      if ($0 ~ /#\[(tokio::)?test[](]/) test = 1
      if ($0 ~ /ignore/) {
        if ($0 ~ /#\[ignore = "L1: root"\]/) lvl = "L1"
        else if ($0 ~ /#\[ignore = "L2: root(, local)?"\]/) lvl = "L2"
        else lvl = "none"
      }
      next
    }
    {
      if (test && match($0, /fn [a-z0-9_]+[ \t]*[(<]/)) {
        name = substr($0, RSTART + 3, RLENGTH - 4); sub(/[ \t]+$/, "", name)
        print "test", name, lvl
      }
      test = 0; lvl = "L0"
    }'
}

# "step <name>": workflow steps.
ci_steps() {
  find_files .github/workflows '*.yml' \
    | xargs -0 sed -n 's/^ *- name: *\([a-z0-9_][a-z0-9_]*\) *$/step \1/p'
}

# "item <line>": headings and checklist lines of the docs.
doc_items() {
  find_files docs '*.md' | xargs -0 awk '/^#+ / || /^[ \t]*- \[[ x]\] / { print "item", $0 }'
}

inventory=$(rust_tests; ci_steps; doc_items)

if ! printf '%s\n' "$inventory" | awk '
  function fail(msg) { print "invariant_xref: FAIL. " msg > "/dev/stderr"; bad = 1 }

  # One name of a V line is complete: it exists, or is validly pending.
  function finish(    missing, n, i, own, rest, l) {
    if (cur == "") return
    items++
    missing = ""
    if (kind == "item") {
      for (i = 1; i <= nitems; i++) if (index(doc[i], cur)) break
      if (i > nitems) missing = "no heading or checklist line in docs/"
    } else {
      rest = note; n = 0
      while (match(rest, /L[0-9]/)) {
        l = substr(rest, RSTART, 2)
        rest = substr(rest, RSTART + 2)
        if (l !~ /L[012]/) { fail(id ": " cur ": level " l " is not an automated level"); continue }
        n++
        if (!((cur " " l) in have)) missing = missing (missing == "" ? "" : ", ") "no " l " test"
      }
      if (n == 0 && !(cur in any)) missing = "no test fn or CI step"
    }
    own = ""
    if (match(note, /pending T[0-9]+/)) own = substr(note, RSTART + 8, RLENGTH - 8)
    if (missing == "" && own != "") fail(id ": " cur " exists: remove \"pending " own "\"")
    else if (missing != "" && own == "") fail(id ": " cur ": " missing)
    else if (missing != "") {
      if (!(own in status)) fail(id ": " cur ": pending " own ", no such §T row")
      else if (status[own] == "x") fail(id ": " cur ": " missing ", but " own " is done")
      else if (index("," cites[own] ",", "," id ",") == 0) fail(id ": " cur ": pending " own ", which does not cite " id)
      else pending++
    }
    cur = ""; note = ""
  }

  function check_v(line,    p, s, i, c, depth, e, outside) {
    if (!match(line, /^- V[0-9]+: /)) { fail("malformed §V line: " substr(line, 1, 60)); return }
    id = substr(line, 3, RLENGTH - 4)
    total++
    if (id != "V" total) fail("expected V" total ", found " id " (ids are 1..n, no gap, no duplicate)")
    p = index(line, " test: ")
    if (!p) { fail(id ": no test: part"); return }
    s = substr(line, p + 7)
    items = 0; cur = ""; note = ""; depth = 0; outside = ""
    for (i = 1; i <= length(s); i++) {
      c = substr(s, i, 1)
      if (c == "(") { depth++; if (depth == 1) continue }
      if (c == ")") { depth--; if (depth == 0) { note = note " "; continue } }
      if (depth > 0) { note = note c; continue }
      if (c == "`" || c == "\"") {
        finish()
        e = index(substr(s, i + 1), c)
        if (!e) { fail(id ": unclosed " c); return }
        cur = substr(s, i + 1, e - 1)
        kind = (c == "\"") ? "item" : "test"
        if (kind == "test" && cur !~ /^[a-z0-9_]+$/) fail(id ": " cur " is not a test name")
        i += e
        continue
      }
      outside = outside c
    }
    finish()
    if (depth != 0) fail(id ": unbalanced parentheses after test:")
    if (outside ~ /L[0-9]/) fail(id ": level outside parentheses")
    if (items == 0) fail(id ": test: names nothing")
  }

  FNR == NR {
    if ($1 == "test") { have[$2 " " $3] = 1; any[$2] = 1 }
    else if ($1 == "step") any[$2] = 1
    else if ($1 == "item") doc[++nitems] = substr($0, 6)
    next
  }
  # V lines wait for END: they need every §T row.
  /^## / { sec = ""; if (index($0, "§V")) sec = "V"; if (index($0, "§T")) sec = "T" }
  sec == "V" && /^- / { v[++nv] = $0 }
  sec == "T" && /^\| *T[0-9]+ *\|/ {
    k = split($0, f, "|")
    for (j = 1; j <= k; j++) gsub(/^ +| +$/, "", f[j])
    status[f[2]] = f[3]; gsub(/ /, "", f[k - 1]); cites[f[2]] = f[k - 1]
  }
  END {
    if (!nv) fail("no §V lines found")
    for (j = 1; j <= nv; j++) check_v(v[j])
    if (bad) exit 1
    printf "invariant_xref: ok (%d ids, %d pending names)\n", total, pending
  }' - "$spec"; then
  exit 1
fi
