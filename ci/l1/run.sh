#!/usr/bin/env bash
# L1 runner (SPEC §C.test, T28): one entry for CI, the nightly VMs and a maintainer box.
#
#   ci/l1/run.sh                  prepare as this user, then sudo test
#   ci/l1/run.sh prepare          build tunnelkeeper + the test binaries, get the Engines bundle,
#                                 write $L1_DIR/env and $L1_DIR/bins
#   ci/l1/run.sh test [args...]   as root: group, fake images, run every binary
#                                 (--test-threads=1 [args...], e.g. a test name filter)
#
# Env: CARGO_TARGET_DIR (nobody must be able to traverse it: the hooks test runs the hook as
#      nobody); TK_L1_ENGINES (dir holding openvpn, openconnect, charon, inside a bundle with
#      sources/: skips the fetch); TK_L1_CACHE (bundle cache, default ~/.cache/tunnelkeeper-l1);
#      TK_L1_KEEP=1 keeps per-test dirs (/run/tk-l1) and staged binaries (/var/lib/tk-l1).
# Engines: cache -> GitHub release engines-<hash> (gh) -> else fail with the build hint (I.ci).
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
target=${CARGO_TARGET_DIR:-$repo/target}
L1_DIR=$target/l1
log() { printf '== l1: %s\n' "$*" >&2; }
die() { printf 'l1: %s\n' "$*" >&2; exit 1; }

case "$(uname -m)" in
  x86_64) platform=linux-x64 ;;
  aarch64) platform=linux-arm64 ;;
  *) die "unsupported arch $(uname -m)" ;;
esac

engines() {
  if [ -n "${TK_L1_ENGINES:-}" ]; then
    echo "$TK_L1_ENGINES"
    return
  fi
  local id cache dir
  id=engines-$("$repo/engines/hash.sh")
  cache=${TK_L1_CACHE:-$HOME/.cache/tunnelkeeper-l1}
  dir=$cache/$id
  if [ ! -x "$dir/$id/bin/$platform/charon" ]; then
    rm -rf "$dir"
    mkdir -p "$dir"
    log "fetch $id"
    if command -v gh >/dev/null \
      && gh release download "$id" --dir "$dir" ${GITHUB_REPOSITORY:+-R "$GITHUB_REPOSITORY"}; then
      (cd "$dir" && sha256sum -c "$id.tar.gz.sha256" >&2 && tar xzf "$id.tar.gz")
    else
      # No release for this hash (engines/** changed in this branch): build it as the engines
      # workflow does, in a clean ubuntu:24.04 (engines/build.sh, engines/deps-ubuntu.sh).
      log "no release $id: building the Engines (slow)"
      command -v docker >/dev/null || die "no release $id and no docker to build it"
      docker run --rm -v "$repo:/src:ro" -v "$dir:/out" ubuntu:24.04 bash -euc '
        apt-get update -qq && apt-get install -y -qq --no-install-recommends git ca-certificates >/dev/null
        cp -a /src /tmp/src && cd /tmp/src
        engines/deps-ubuntu.sh >/dev/null
        engines/build.sh /out/'"$id" >&2 # stdout = this function's answer
    fi
  fi
  [ -x "$dir/$id/bin/$platform/charon" ] || die "no Engines in $dir/$id/bin/$platform"
  echo "$dir/$id/bin/$platform"
}

bins() {
  cargo test --locked "$@" --no-run --message-format=json \
    | jq -r 'select(.reason == "compiler-artifact" and .executable != null and .target.kind == ["test"]) | .executable'
}

prepare() {
  cd "$repo"
  log "build"
  cargo build --locked -p tunnelkeeper
  mkdir -p "$L1_DIR"
  # mode<TAB>binary: l1 = this harness; hooks = B18 hook as nobody on a real pipe; netns = real
  # Platform in a fresh netns; resolved = real Platform DNS against the host's systemd-resolved.
  {
    bins -p tunnelkeeper-l1 | sed 's/^/l1\t/'
    bins -p tunnelkeeper --test hooks | sed 's/^/hooks\t/'
    bins -p tunnelkeeper-platform --test linux_netns | sed 's/^/netns\t/'
    bins -p tunnelkeeper-platform --test linux_root | sed 's/^/resolved\t/'
  } > "$L1_DIR/bins"
  [ "$(grep -c . "$L1_DIR/bins")" -ge 5 ] || die "missing test binaries: $(cat "$L1_DIR/bins")"
  {
    printf 'TK_L1_EXE=%q\n' "$target/debug/tunnelkeeper"
    printf 'TK_L1_ENGINES=%q\n' "$(engines)"
    printf 'TK_L1_REPO=%q\n' "$repo"
  } > "$L1_DIR/env"
  log "prepared: $L1_DIR/env"
}

# True when nobody can run $1 (hooks test: openconnect runs the hook after -U nobody).
nobody_can_run() {
  local group
  group=$(id -gn nobody)
  setpriv --reuid=nobody --regid="$group" --clear-groups test -x "$1"
}

# What a crashed or timed-out test process left behind: L1 units, fake containers, netns.
cleanup() {
  local u n
  for u in $(systemctl list-units --all --plain --no-legend 'tkl1-*' | awk '{print $1}'); do
    systemctl stop "$u" 2>/dev/null || true
    systemctl reset-failed "$u" 2>/dev/null || true
  done
  docker ps -aq --filter name=tkl1-fake | xargs -r docker rm -f >/dev/null
  for n in $(ip netns list | awk '/^tkl1-/{print $1}'); do ip netns del "$n"; done
}

run_tests() {
  [ "$(id -u)" -eq 0 ] || die "test needs root"
  [ -f "$L1_DIR/env" ] || die "run ci/l1/run.sh prepare first"
  set -a
  # shellcheck disable=SC1091
  . "$L1_DIR/env"
  set +a
  getent group tunnelkeeper >/dev/null || groupadd -r tunnelkeeper
  cleanup
  # The bundle's pinned sources (openconnect's fake servers come from its tarball).
  local sources
  sources=$(cd "$TK_L1_ENGINES/../.." && pwd)/sources
  [ -d "$sources" ] || die "no sources/ next to $TK_L1_ENGINES (Engines bundle layout)"
  for d in "$TK_L1_REPO"/ci/l1/fakes/*/; do
    name=$(basename "$d")
    log "image tk-l1-$name"
    docker build -q --build-context "engine-sources=$sources" -t "tk-l1-$name" "$d" >/dev/null
  done
  local fail=0 mode bin
  while IFS=$'\t' read -r mode bin; do
    log "run $mode $(basename "$bin")"
    case "$mode" in
      l1) "$bin" --ignored --test-threads=1 "$@" || fail=1 ;;
      hooks)
        nobody_can_run "$TK_L1_EXE" || die "nobody cannot run $TK_L1_EXE: use a CARGO_TARGET_DIR nobody can traverse"
        "$bin" --test-threads=1 "$@" || fail=1
        ;;
      netns) unshare -n "$bin" --ignored --test-threads=1 "$@" || fail=1 ;;
      resolved)
        systemctl is-active -q systemd-resolved || die "linux_root needs a running systemd-resolved"
        "$bin" --ignored --test-threads=1 "$@" || fail=1
        ;;
      *) die "unknown mode $mode" ;;
    esac
  done < "$L1_DIR/bins"
  cleanup
  [ "${TK_L1_KEEP:-}" = 1 ] || rm -rf /run/tk-l1 /var/lib/tk-l1
  return "$fail"
}

case "${1:-all}" in
  prepare) prepare ;;
  test) shift; run_tests "$@" ;;
  all) prepare; sudo -E env "PATH=$PATH" "$0" test ;;
  *) die "usage: $0 [prepare | test [args...]]" ;;
esac
