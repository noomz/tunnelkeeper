#!/usr/bin/env bash
# L2 runner (SPEC §C.test, T29): the real Daemon under launchd on a Mac (hosted macos-26, a Tart VM,
# or a maintainer Mac by explicit choice: ci/l2/local.sh). Changes the machine's routes and DNS.
#
#   ci/l2/run.sh prepare          build + fetch Engines; writes a self-contained kit to $TK_L2_KIT
#   <kit>/run.sh sign             as the user: sign the kit's binaries with a throwaway identity
#   <kit>/run.sh test [args...]   as root: group, run the test binaries (--test-threads=1 [args...])
#
# Needs (prepare): cargo, gh, jq, uv.
# Kit: MacOS/tunnelkeeper, Helpers/{openvpn,openconnect,charon} (signed), engines/ (unsigned, for the
# fakes), tests/ (one binary per L2 test file), run.sh, sign.sh. Copy it to the Mac under test.
# Env: CARGO_TARGET_DIR; TK_L2_KIT (default <target>/l2-kit); TK_L2_ENGINES (bundle bin dir);
#      TK_L2_CACHE (default ~/.cache/tunnelkeeper-l2).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
log() { printf '== l2: %s\n' "$*" >&2; }
die() { printf 'l2: %s\n' "$*" >&2; exit 1; }
platform=macos-arm64
[ -f "$here/MacOS/tunnelkeeper" ] && kit=$here

# openconnect's own fake GP + Fortinet servers (V36), from the bundle's pinned tarball, with a
# standalone Python + hash-pinned Flask: the Mac under test may have no Python.
fakes() {
  local v sum tar py
  v=$(awk '$1=="openconnect"{print $2}' "$repo/engines/engines.lock")
  sum=$(awk '$1=="openconnect"{print $5}' "$repo/engines/engines.lock")
  tar=$1/../../sources/openconnect-$v.tar.gz
  echo "$sum  $tar" | shasum -a 256 -c - >&2
  mkdir -p "$kit/fakes"
  tar xzf "$tar" -C "$kit/fakes" --strip-components 2 \
    "openconnect-$v/tests/fake-gp-server.py" "openconnect-$v/tests/fake-fortinet-server.py"
  uv python install --quiet --no-bin --install-dir "$kit/python" 3.13
  py=$(echo "$kit"/python/cpython-3.13.*/bin/python3.13)
  uv pip install --quiet --python "$py" --target "$kit/pylib" --require-hashes -r "$here/requirements.txt"
}

# Cache -> release engines-<hash> -> refuse (the engines workflow builds it on push; I.ci).
engines() {
  [ -z "${TK_L2_ENGINES:-}" ] || { echo "$TK_L2_ENGINES"; return; }
  local id dir
  id=engines-$("$repo/engines/hash.sh")
  dir=${TK_L2_CACHE:-$HOME/.cache/tunnelkeeper-l2}/$id
  if [ ! -x "$dir/$id/bin/$platform/charon" ]; then
    rm -rf "$dir"; mkdir -p "$dir"
    log "fetch $id"
    gh release download "$id" --dir "$dir" ${GITHUB_REPOSITORY:+-R "$GITHUB_REPOSITORY"} \
      || die "no release $id (engines/** changed? run the engines workflow)"
    (cd "$dir" && shasum -a 256 -c "$id.tar.gz.sha256" >&2 && tar xzf "$id.tar.gz")
  fi
  [ -x "$dir/$id/bin/$platform/charon" ] || die "no Engines in $dir/$id/bin/$platform"
  echo "$dir/$id/bin/$platform"
}

prepare() {
  repo=$(cd "$here/../.." && pwd)
  cd "$repo"
  local target eng n b
  target=${CARGO_TARGET_DIR:-$repo/target}
  kit=${TK_L2_KIT:-$target/l2-kit}
  eng=$(engines)
  log "build"
  cargo build --locked -p tunnelkeeper
  rm -rf "$kit"
  mkdir -p "$kit"/{MacOS,Helpers,engines,tests}
  cp "$target/debug/tunnelkeeper" "$kit/MacOS/"
  cp "$eng"/{openvpn,openconnect,charon} "$kit/Helpers/"
  cp "$eng"/openvpn "$kit/engines/"
  fakes "$eng"
  # By package: other crates have test targets with the same names.
  cargo test --locked -p tunnelkeeper-l2 --tests --no-run --message-format=json \
    | jq -r 'select(.reason == "compiler-artifact" and .executable != null and .target.kind == ["test"])
        | "\(.target.name)\t\(.executable)"' > "$kit/bins"
  [ "$(grep -c . "$kit/bins")" -ge 2 ] || die "missing test binaries: $(cat "$kit/bins")"
  while IFS=$'\t' read -r n b; do
    cp "$b" "$kit/tests/$n"
  done < "$kit/bins"
  rm "$kit/bins"
  cp "$here/run.sh" "$here/sign.sh" "$kit/"
  log "kit: $kit"
}

sign() {
  [ -n "${kit:-}" ] || die "run sign from the kit"
  local i=space.noomz.tunnelkeeper
  "$kit/sign.sh" "$kit/keys" "$kit/MacOS/tunnelkeeper=$i.cli" \
    "$kit/Helpers/openvpn=$i.engine.openvpn" "$kit/Helpers/openconnect=$i.engine.openconnect" \
    "$kit/Helpers/charon=$i.engine.charon"
}

# `route get` exits 0 without a route too: its gateway line is the answer.
default_router() { route -n get default 2>/dev/null | awk '$1 == "gateway:" { print $2 }'; }

restore_default_route() { # <router>
  [ -n "$1" ] && [ -z "$(default_router)" ] || return 0
  log "default route gone: restoring it"
  route -n add default "$1" >&2
  [ -n "$(default_router)" ] || log "default route NOT restored (router $1)"
}

run_tests() {
  [ -n "${kit:-}" ] || die "run test from the kit"
  [ "$(id -u)" -eq 0 ] || die "test needs root"
  launchctl print system/space.noomz.tunnelkeeper.daemon >/dev/null 2>&1 \
    && die "a real tunnelkeeper Daemon is registered here: refusing"
  launchctl print system/space.noomz.tunnelkeeper.l2 >/dev/null 2>&1 && die "an L2 job is already running"
  local p
  for p in /var/run/tunnelkeeper "/Library/Application Support/tunnelkeeper" /Library/Logs/tunnelkeeper; do
    [ ! -e "$p" ] || die "$p exists (real install or leftover): refusing"
  done
  export TK_L2_STAGE=$kit TK_L2_ENGINES=$kit/engines
  local made_group=0 fail=0 bin router
  # ipsec_no_source deletes the default route; a killed test process cannot put it back.
  router=$(default_router)
  if ! dscl . -read /Groups/tunnelkeeper >/dev/null 2>&1; then
    dseditgroup -o create -q tunnelkeeper
    made_group=1
  fi
  # Values expand now: locals are gone when EXIT fires.
  # shellcheck disable=SC2064
  trap "launchctl bootout system/space.noomz.tunnelkeeper.l2 2>/dev/null || true
    pkill -9 -f '$kit/fakes/' || true
    rm -rf /var/run/tunnelkeeper /var/run/tunnelkeeper-user '/Library/Application Support/tunnelkeeper' /Library/Logs/tunnelkeeper /Library/tk-l2
    ifconfig lo0 -alias 10.231.0.1 2>/dev/null || true
    restore_default_route '$router'
    [ $made_group = 0 ] || dseditgroup -o delete -q tunnelkeeper" EXIT
  mkdir -p /Library/tk-l2
  for bin in "$kit"/tests/*; do
    # local_*: need a Gateway host on the LAN (ci/l2/local.sh, T44); hosted runners have none.
    case $(basename "$bin") in
      # The Gateway host on the guest's own LAN: ci/l2/local.sh --bridged (T72).
      local_onlink) [ -n "${TK_L2_REMOTE:-}" ] && [ -n "${TK_L2_ONLINK:-}" ] || { log "skip $(basename "$bin"): not bridged (TK_L2_ONLINK)"; continue; } ;;
      local_*) [ -n "${TK_L2_REMOTE:-}" ] || { log "skip $(basename "$bin"): no TK_L2_REMOTE"; continue; } ;;
    esac
    log "run $(basename "$bin")"
    # A binary with no L2 test is the wrong one: never a silent pass.
    [ "$("$bin" --ignored --list 2>/dev/null | grep -c ': test$')" -ge 1 ] || { log "no L2 tests in $bin"; fail=1; continue; }
    "$bin" --ignored --test-threads=1 "$@" || fail=1
  done
  return "$fail"
}

case "${1:-}" in
  prepare) prepare ;;
  sign) sign ;;
  test) shift; run_tests "$@" ;;
  *) die "usage: $0 prepare | sign | test [args...]" ;;
esac
