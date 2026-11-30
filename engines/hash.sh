#!/usr/bin/env bash
# Engine bundle id (SPEC §C.pkg): sha256 over the git-tracked files under engines/ plus the
# engines workflow, LC_ALL=C path order; prints the first 16 hex. Bundle = engines-<id>.
set -euo pipefail

cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

git ls-files -z -- engines .github/workflows/engines.yml | LC_ALL=C sort -z \
  | while IFS= read -r -d '' f; do sha256 "$f"; done \
  | sha256 | cut -c1-16
