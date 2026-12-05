#!/usr/bin/env bash
# Test of packaging/linux/publish.sh (T35) against a local bare repo in a temp dir: never a real remote.
# Needs Linux (apt-repo.sh needs dpkg-scanpackages), git, gpg, gpgv, dpkg-dev, xz. On macOS run it in a
# container:
#   docker run --rm -v "$PWD":/src:ro -e CI=1 ubuntu:24.04 /src/ci/linux_publish_test.sh
# As root with CI=1 or TK_TEST_INSTALL_DEPS=1 it installs its own apt deps. publish.sh refuses CI, so the
# test runs it with CI unset; it copies publish.sh + apt-repo.sh into a throwaway clone whose origin is the
# bare repo, so the script's own checkout is never touched.
# shellcheck disable=SC2015  # "cmd && ok || bad": ok never fails
set -euo pipefail

[ "$(uname -s)" = Linux ] || { echo "linux_publish_test: needs Linux; use the docker command in the header" >&2; exit 2; }
src=$(cd "$(dirname "$0")/.." && pwd)

need="git gpg gpgv dpkg-deb dpkg-scanpackages xz gzip"
missing() { for t in $need; do command -v "$t" >/dev/null 2>&1 || return 0; done; return 1; }
if missing && { [ -n "${CI:-}" ] || [ -n "${TK_TEST_INSTALL_DEPS:-}" ]; } && [ "$(id -u)" = 0 ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq && apt-get install -y -qq git gnupg gpgv dpkg-dev xz-utils >/dev/null
fi
for t in $need; do command -v "$t" >/dev/null 2>&1 || { echo "linux_publish_test: missing $t" >&2; exit 2; }; done

work=$(mktemp -d)
trap 'gpgconf --kill all 2>/dev/null || true; rm -rf "$work"' EXIT
export GNUPGHOME=$work/gnupg
mkdir -m700 "$GNUPGHOME"
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
export GIT_CONFIG_NOSYSTEM=1 HOME=$work/home
mkdir -p "$HOME"
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

genkey() { # <name> → fingerprint
  gpg --batch --passphrase '' --quick-generate-key "$1 <$1@example.invalid>" ed25519 sign never >/dev/null 2>&1
  gpg --batch --with-colons --list-keys "$1" | awk -F: '$1=="fpr"{print $10; exit}'
}
mkdeb() { # <version> [note] → $work/debs/tkdummy_<v>_all.deb
  local d=$work/deb-$1
  rm -rf "$d"
  mkdir -p "$d/DEBIAN" "$d/usr/share/doc/tkdummy" "$work/debs"
  printf 'Package: tkdummy\nVersion: %s\nArchitecture: all\nMaintainer: t <t@example.invalid>\nDescription: dummy\n' "$1" >"$d/DEBIAN/control"
  echo "tkdummy $1 ${2:-}" >"$d/usr/share/doc/tkdummy/note"
  dpkg-deb --root-owner-group --build "$d" "$work/debs/tkdummy_$1_all.deb" >/dev/null
}

k1=$(genkey key1)
k2=$(genkey key2)
mkdeb 1.0
mkdeb 1.1

origin=$work/origin.git
git init -q --bare -b main "$origin"
clone=$work/clone
git init -q -b main "$clone"
mkdir -p "$clone/packaging/linux"
cp "$src/packaging/linux/publish.sh" "$src/packaging/linux/apt-repo.sh" "$clone/packaging/linux/"
git -C "$clone" add -A
git -C "$clone" commit -q -m init
git -C "$clone" remote add origin "$origin"
git -C "$clone" push -q origin main
publish=$clone/packaging/linux/publish.sh
aptrepo=$clone/packaging/linux/apt-repo.sh

pub() { env -u CI TK_PUBLISH=1 "$publish" "$@" >"$work/pub.log" 2>&1; }
head_of() { git -C "$origin" rev-parse -q --verify refs/heads/gh-pages || true; }
published() { git -C "$origin" ls-tree -r --name-only refs/heads/gh-pages | LC_ALL=C sort | tr '\n' ' '; }
mktree() { # <dir> <key> <deb>...: apt-repo.sh build (dir may be seeded already)
  local dir=$1 key=$2
  shift 2
  TK_APT_KEY=$key "$aptrepo" "$dir" "$@" >"$work/apt.log" 2>&1 || { cat "$work/apt.log"; return 1; }
}
refused() { # <check> <log pattern> <cmd...>: cmd fails, log matches, gh-pages unchanged
  local name=$1 pat=$2 before
  shift 2
  before=$(head_of)
  if "$@"; then bad "$name (not refused)"; cat "$work/pub.log"; return; fi
  grep -q -- "$pat" "$work/pub.log" && [ "$(head_of)" = "$before" ] && ok "$name" || { cat "$work/pub.log"; bad "$name"; }
}

# 1. First publish: no gh-pages yet.
t1=$work/t1
env -u CI "$publish" seed "$t1" >"$work/pub.log" 2>&1 && grep -q 'nothing to seed' "$work/pub.log" \
  && ok "seed without gh-pages: nothing to seed" || bad "seed without gh-pages: nothing to seed"
mktree "$t1" "$k1" "$work/debs/tkdummy_1.0_all.deb"
if env -u CI "$publish" "$t1" >"$work/pub.log" 2>&1; then bad "dry run pushes nothing"; else
  [ -z "$(head_of)" ] && grep -q 'Set TK_PUBLISH=1' "$work/pub.log" && ok "dry run pushes nothing" || bad "dry run pushes nothing"
fi
# Tree checks run on the first publish too (no published keyring to compare with yet).
t1p=$work/t1p
cp -a "$t1" "$t1p"
pk=$(find "$t1p/dists/stable" -name Packages | head -1)
echo "Description: added after signing" >>"$pk"
refused "first publish: Packages edited after signing refused" "does not match its SHA256 line" pub "$t1p"
t1g=$work/t1g
cp -a "$t1" "$t1g"
gpg --batch --yes --local-user "$k2" --armor --detach-sign -o "$t1g/dists/stable/Release.gpg" "$t1g/dists/stable/Release"
refused "first publish: Release.gpg from another key refused" "Release.gpg does not verify" pub "$t1g"
t1i=$work/t1i
cp -a "$t1" "$t1i"
gpg --batch --yes --local-user "$k2" --clearsign -o "$t1i/dists/stable/InRelease" "$t1i/dists/stable/Release"
refused "first publish: InRelease from another key refused" "InRelease does not verify against" pub "$t1i"
pub "$t1" && [ -n "$(head_of)" ] && grep -q "verify against the tree's keyring" "$work/pub.log" && ok "first publish creates gh-pages" || { cat "$work/pub.log"; bad "first publish creates gh-pages"; }
case " $(published) " in *" apt/pool/main/t/tkdummy/tkdummy_1.0_all.deb "*" apt/tunnelkeeper-archive-keyring.gpg "*) ok "gh-pages holds apt/ tree" ;; *) bad "gh-pages holds apt/ tree: $(published)" ;; esac
case " $(published) " in *" .nojekyll "*) ok "gh-pages has .nojekyll" ;; *) bad "gh-pages has .nojekyll" ;; esac
[ -z "$(git -C "$clone" branch --list gh-pages)" ] && [ "$(git -C "$clone" worktree list | wc -l)" = 1 ] && [ -z "$(git -C "$clone" status --porcelain)" ] \
  && ok "clone untouched (no local gh-pages, no worktree, clean)" || bad "clone untouched (no local gh-pages, no worktree, clean)"
first=$(head_of)
pub "$t1" && grep -q 'already up to date' "$work/pub.log" && [ "$(head_of)" = "$first" ] \
  && ok "same tree again: up to date, no commit" || bad "same tree again: up to date, no commit"

# 2. A tree without the published .deb is refused.
t2=$work/t2
mktree "$t2" "$k1" "$work/debs/tkdummy_1.1_all.deb"
refused "tree dropping a published .deb refused" "is missing from" pub "$t2"
# Seeded file but index not rebuilt: refused.
env -u CI "$publish" seed "$t2" >/dev/null 2>&1
refused "seeded .deb not in Packages refused" "is not in .*Packages" pub "$t2"

# 3. seed → apt-repo.sh → publish keeps every .deb; fast-forward on the old head.
t3=$work/t3
env -u CI "$publish" seed "$t3" >"$work/pub.log" 2>&1 && grep -q 'seeded 1 ' "$work/pub.log" && [ -f "$t3/pool/main/t/tkdummy/tkdummy_1.0_all.deb" ] \
  && ok "seed copies the published pool" || { cat "$work/pub.log"; bad "seed copies the published pool"; }
mktree "$t3" "$k1" "$work/debs/tkdummy_1.1_all.deb"
pub "$t3" && grep -q 'verifies against the published keyring' "$work/pub.log" && ok "seeded tree, same key: published" || { cat "$work/pub.log"; bad "seeded tree, same key: published"; }
case " $(published) " in *"tkdummy_1.0_all.deb "*"tkdummy_1.1_all.deb "*) ok "gh-pages keeps 1.0 and adds 1.1" ;; *) bad "gh-pages keeps 1.0 and adds 1.1: $(published)" ;; esac
[ "$(git -C "$origin" rev-parse refs/heads/gh-pages^)" = "$first" ] && ok "push is a fast-forward of the old gh-pages" || bad "push is a fast-forward of the old gh-pages"

# 4. A published .deb rebuilt with other bytes is refused (seed and publish).
t4=$work/t4
mkdir -p "$t4/pool/main/t/tkdummy"
mkdeb 1.0 rebuilt
cp "$work/debs/tkdummy_1.0_all.deb" "$t4/pool/main/t/tkdummy/"
env -u CI "$publish" seed "$t4" >"$work/pub.log" 2>&1 && bad "seed over a differing .deb refused" || { grep -q 'differs from the published' "$work/pub.log" && ok "seed over a differing .deb refused" || bad "seed over a differing .deb refused"; }
cp "$work/debs/tkdummy_1.0_all.deb" "$work/rebuilt.deb"
mkdeb 1.0
t4b=$work/t4b
cp -a "$t3" "$t4b"
cp "$work/rebuilt.deb" "$t4b/pool/main/t/tkdummy/tkdummy_1.0_all.deb"
mktree "$t4b" "$k1" "$work/debs/tkdummy_1.1_all.deb"
refused "tree with a rewritten published .deb refused" "differs from the published" pub "$t4b"

# 5. Anything but dists/, pool/, keyring files is refused.
t5=$work/t5
cp -a "$t3" "$t5"
echo x >"$t5/README"
refused "extra top-level file refused" "holds README" pub "$t5"
rm "$t5/README"
echo x >"$t5/.hidden"
refused "extra hidden file refused" "holds .hidden" pub "$t5"

# 6. Key change: refused unless TK_PUBLISH_NEW_KEY=1.
t6=$work/t6
env -u CI "$publish" seed "$t6" >/dev/null 2>&1
mktree "$t6" "$k2" "$work/debs/tkdummy_1.1_all.deb"
refused "InRelease signed by another key refused" "does not verify against the keyring published" pub "$t6"
before=$(head_of)
if TK_PUBLISH_NEW_KEY=1 pub "$t6" && [ "$(head_of)" != "$before" ] && grep -q 'signed by a new key' "$work/pub.log"; then ok "key change with TK_PUBLISH_NEW_KEY=1 published"; else cat "$work/pub.log"; bad "key change with TK_PUBLISH_NEW_KEY=1 published"; fi
git -C "$origin" show refs/heads/gh-pages:apt/tunnelkeeper-archive-keyring.gpg >"$work/now.gpg"
[ "$(gpg --batch --with-colons --show-keys "$work/now.gpg" | awk -F: '$1=="fpr"{print $10; exit}')" = "$k2" ] \
  && ok "published keyring is the new key" || bad "published keyring is the new key"

# 7. Unreachable origin: abort, no branch created anywhere.
clone2=$work/clone2
git clone -q "$origin" "$clone2"
cp "$publish" "$clone2/packaging/linux/publish.sh"
git -C "$clone2" remote set-url origin "$work/nowhere.git"
if env -u CI TK_PUBLISH=1 "$clone2/packaging/linux/publish.sh" "$t3" >"$work/pub.log" 2>&1; then bad "unreachable origin aborts"; else
  grep -q 'git ls-remote .* failed' "$work/pub.log" && [ ! -e "$work/nowhere.git" ] && [ -z "$(git -C "$clone2" branch --list gh-pages)" ] \
    && ok "unreachable origin aborts (no orphan branch)" || { cat "$work/pub.log"; bad "unreachable origin aborts (no orphan branch)"; }
fi
if env -u CI "$clone2/packaging/linux/publish.sh" seed "$work/t7" >"$work/pub.log" 2>&1; then bad "seed with unreachable origin aborts"; else ok "seed with unreachable origin aborts"; fi

# 8. CI refused.
CI=1 TK_PUBLISH=1 "$publish" "$t3" >"$work/pub.log" 2>&1 && bad "refuses in CI" || { grep -q 'refusing to run in CI' "$work/pub.log" && ok "refuses in CI" || bad "refuses in CI"; }

[ "$fail" = 0 ] && echo "linux_publish_test: all passed" || { echo "linux_publish_test: FAILED"; exit 1; }
