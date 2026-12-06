#!/usr/bin/env bash
# L0-style test of packaging/linux/apt-repo.sh against real apt (T35). Needs Linux, gpg, dpkg-dev, xz.
# On macOS run it in a container:
#   docker run --rm -v "$PWD":/src:ro -e CI=1 ubuntu:24.04 /src/ci/linux_apt_repo_test.sh
# As root with CI=1 or TK_TEST_INSTALL_DEPS=1 it installs its own apt deps.
# shellcheck disable=SC2015  # "cmd && ok || bad": ok never fails
set -euo pipefail

[ "$(uname -s)" = Linux ] || { echo "linux_apt_repo_test: needs Linux; use the docker command in the header" >&2; exit 2; }
repo=$(cd "$(dirname "$0")/.." && pwd)

need="gpg dpkg-deb dpkg-scanpackages xz gzip apt-get apt-cache"
missing() { for t in $need; do command -v "$t" >/dev/null 2>&1 || return 0; done; return 1; }
if missing && { [ -n "${CI:-}" ] || [ -n "${TK_TEST_INSTALL_DEPS:-}" ]; } && [ "$(id -u)" = 0 ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq && apt-get install -y -qq gnupg dpkg-dev xz-utils >/dev/null
fi
for t in $need; do command -v "$t" >/dev/null 2>&1 || { echo "linux_apt_repo_test: missing $t" >&2; exit 2; }; done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GNUPGHOME=$work/gnupg
mkdir -m700 "$GNUPGHOME"
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

genkey() { # <name> → fingerprint
  gpg --batch --passphrase '' --quick-generate-key "$1 <$1@example.invalid>" ed25519 sign never >/dev/null 2>&1
  gpg --batch --with-colons --list-keys "$1" | awk -F: '$1=="fpr"{print $10; exit}'
}
mkdeb() { # <pkg> <version> <arch>
  local d=$work/deb-$1-$2-$3
  mkdir -p "$d/DEBIAN" "$d/usr/share/doc/$1"
  printf 'Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: t <t@example.invalid>\nDescription: dummy\n' "$1" "$2" "$3" >"$d/DEBIAN/control"
  echo "$1 $2" >"$d/usr/share/doc/$1/note"
  dpkg-deb --root-owner-group --build "$d" "$work/${1}_${2}_$3.deb" >/dev/null
}

signer=$(genkey signer)
other=$(genkey other)
for a in amd64 arm64 all; do mkdeb tkdummy 1.0 "$a"; done
native=$(dpkg --print-architecture)

# A copy: beside a committed tunnelkeeper-archive-keyring.asc the script takes that key only (below).
mkdir "$work/bin"
install -m 0755 "$repo/packaging/linux/apt-repo.sh" "$work/bin/apt-repo.sh"
aptrepo=$work/bin/apt-repo.sh

repo_out=$work/repo
TK_APT_KEY=$signer "$aptrepo" "$repo_out" "$work"/tkdummy_1.0_*.deb >"$work/build.log" 2>&1 \
  && ok "apt-repo.sh builds" || { cat "$work/build.log"; bad "apt-repo.sh builds"; exit 1; }
grep -q '^deb \[signed-by=/usr/share/keyrings/tunnelkeeper-archive-keyring.gpg\] https://noomz.github.io/tunnelkeeper/apt stable main' "$work/build.log" \
  && ok "prints sources line" || bad "prints sources line"

# TK_APT_KEY is required, and only as a full fingerprint (a user id can match several keys)
if env -u TK_APT_KEY "$aptrepo" "$work/x" "$work/tkdummy_1.0_all.deb" >/dev/null 2>&1; then bad "TK_APT_KEY required"; else ok "TK_APT_KEY required"; fi
for k in signer "${signer:24}" "${signer}0"; do
  if TK_APT_KEY=$k "$aptrepo" "$work/x-$k" "$work/tkdummy_1.0_all.deb" >"$work/k.log" 2>&1; then
    bad "TK_APT_KEY '$k' rejected"
  else
    grep -q 'must be a 40-hex-digit fingerprint' "$work/k.log" && [ ! -e "$work/x-$k" ] && ok "TK_APT_KEY '$k' rejected before use" || bad "TK_APT_KEY '$k' rejected before use"
  fi
done
lower=$(printf '%s' "$signer" | tr 'A-F' 'a-f')
TK_APT_KEY=$lower "$aptrepo" "$work/repo-lower" "$work/tkdummy_1.0_all.deb" >/dev/null 2>&1 \
  && ok "lower-case fingerprint accepted" || bad "lower-case fingerprint accepted"

gpg --batch --export "$signer" >"$work/signer.gpg"
gpg --batch --export "$other" >"$work/other.gpg"
cmp -s "$work/signer.gpg" "$repo_out/tunnelkeeper-archive-keyring.gpg" && ok "exported keyring is signer's key" || bad "exported keyring is signer's key"

# A committed keyring beside the script: only its key signs, and its bytes are what gets published.
mkdir "$work/pinned"
install -m 0755 "$repo/packaging/linux/apt-repo.sh" "$work/pinned/apt-repo.sh"
gpg --batch --armor --export "$signer" >"$work/pinned/tunnelkeeper-archive-keyring.asc"
TK_APT_KEY=$signer "$work/pinned/apt-repo.sh" "$work/repo-pinned" "$work/tkdummy_1.0_all.deb" >/dev/null 2>&1 \
  && cmp -s "$work/pinned/tunnelkeeper-archive-keyring.asc" "$work/repo-pinned/tunnelkeeper-archive-keyring.asc" \
  && ok "committed keyring: its key builds, its bytes published" || bad "committed keyring: its key builds, its bytes published"
if TK_APT_KEY=$other "$work/pinned/apt-repo.sh" "$work/repo-pinned-other" "$work/tkdummy_1.0_all.deb" >"$work/k.log" 2>&1; then
  bad "committed keyring: other key refused"
else
  grep -q 'primary fingerprints differ' "$work/k.log" && ok "committed keyring: other key refused" || { cat "$work/k.log"; bad "committed keyring: other key refused"; }
fi
# The repo's own keyring (T36): one primary key, public only, and a throwaway key is refused in place.
real=$repo/packaging/linux/tunnelkeeper-archive-keyring.asc
if [ -f "$real" ]; then
  [ "$(gpg --batch --with-colons --show-keys "$real" | grep -c '^pub:')" = 1 ] && ! grep -q 'PRIVATE KEY' "$real" \
    && ok "repo keyring: one public primary key" || bad "repo keyring: one public primary key"
  if TK_APT_KEY=$signer "$repo/packaging/linux/apt-repo.sh" "$work/repo-real" "$work/tkdummy_1.0_all.deb" >"$work/k.log" 2>&1; then
    bad "repo keyring: throwaway key refused"
  else
    grep -q 'primary fingerprints differ' "$work/k.log" && ok "repo keyring: throwaway key refused" || { cat "$work/k.log"; bad "repo keyring: throwaway key refused"; }
  fi
fi

# A cert-only primary key that signs with a subkey: the keyring must carry the subkey (no 'fpr!').
gpg --batch --passphrase '' --quick-generate-key "subsigner <subsigner@example.invalid>" ed25519 cert never >/dev/null 2>&1
subsigner=$(gpg --batch --with-colons --list-keys subsigner | awk -F: '$1=="fpr"{print $10; exit}')
gpg --batch --passphrase '' --quick-add-key "$subsigner" ed25519 sign never >/dev/null 2>&1
sub_out=$work/repo-sub
TK_APT_KEY=$subsigner "$aptrepo" "$sub_out" "$work"/tkdummy_1.0_*.deb >/dev/null 2>&1 \
  && ok "apt-repo.sh builds with a signing subkey" || bad "apt-repo.sh builds with a signing subkey"
[ "$(gpg --batch --with-colons --show-keys "$sub_out/tunnelkeeper-archive-keyring.gpg" | grep -c '^pub:')" = 1 ] \
  && ok "subkey keyring: one primary key" || bad "subkey keyring: one primary key"

# apt_update <repo tree> <keyring>: runs apt-get update isolated; lists in a fresh dir
apt_update() {
  local t=$work/apt-$RANDOM
  mkdir -p "$t/lists/partial" "$t/cache/archives/partial"
  echo "deb [signed-by=$2] file://$1 stable main" >"$t/sources.list"
  APT_OPTS=(-o Dir::Etc::sourcelist="$t/sources.list" -o Dir::Etc::sourceparts=- -o Dir::State::lists="$t/lists"
    -o Dir::Cache="$t/cache" -o APT::Get::List-Cleanup=0 -o APT::Sandbox::User=root -o Debug::NoLocking=1)
  apt-get "${APT_OPTS[@]}" update >"$work/update.log" 2>&1
}

if apt_update "$repo_out" "$work/signer.gpg"; then ok "apt-get update (signed-by signer)"; else cat "$work/update.log"; bad "apt-get update (signed-by signer)"; fi
if apt_update "$sub_out" "$sub_out/tunnelkeeper-archive-keyring.gpg"; then ok "apt-get update (signing subkey, repo's own keyring)"; else cat "$work/update.log"; bad "apt-get update (signing subkey, repo's own keyring)"; fi
apt_update "$repo_out" "$work/signer.gpg" >/dev/null 2>&1 || true
apt-cache "${APT_OPTS[@]}" policy tkdummy 2>&1 | grep -q 'Candidate: 1.0' && ok "apt-cache policy shows 1.0" || bad "apt-cache policy shows 1.0"
grep -q '^Architectures: amd64 arm64$' "$repo_out/dists/stable/Release" && ok "Release lists both architectures" || bad "Release lists both architectures"
[ -f "$repo_out/dists/stable/main/binary-$native/Packages.xz" ] || bad "Packages.xz present"

# adding a new version keeps the old .deb in pool
mkdeb tkdummy 1.1 "$native"
TK_APT_KEY=$signer "$aptrepo" "$repo_out" "$work/tkdummy_1.1_$native.deb" >/dev/null 2>&1
[ -f "$repo_out/pool/main/t/tkdummy/tkdummy_1.0_$native.deb" ] && [ -f "$repo_out/pool/main/t/tkdummy/tkdummy_1.1_$native.deb" ] \
  && ok "older .deb kept in pool" || bad "older .deb kept in pool"
apt_update "$repo_out" "$work/signer.gpg" && apt-cache "${APT_OPTS[@]}" policy tkdummy 2>&1 | grep -q 'Candidate: 1.1' \
  && ok "update after adding: candidate 1.1" || bad "update after adding: candidate 1.1"

# tampered Packages (all compressions, so apt cannot pick an intact one) must fail
tam=$work/tampered
cp -a "$repo_out" "$tam"
for a in amd64 arm64; do
  p=$tam/dists/stable/main/binary-$a/Packages
  echo "Description: tampered" >>"$p"
  gzip -9nc "$p" >"$p.gz"
  xz -9ec "$p" >"$p.xz"
done
if apt_update "$tam" "$work/signer.gpg"; then bad "tampered Packages rejected"; else ok "tampered Packages rejected"; fi

# tampered Release (InRelease body edited) must fail
tam2=$work/tampered2
cp -a "$repo_out" "$tam2"
sed -i 's/^Codename: stable$/Codename: evil/' "$tam2/dists/stable/InRelease"
if apt_update "$tam2" "$work/signer.gpg"; then bad "tampered InRelease rejected"; else ok "tampered InRelease rejected"; fi

# repo signed by a key that is not in signed-by must fail
if apt_update "$repo_out" "$work/other.gpg"; then bad "wrong signed-by key rejected"; else ok "wrong signed-by key rejected"; fi

[ "$fail" = 0 ] && echo "linux_apt_repo_test: all passed" || { echo "linux_apt_repo_test: FAILED"; exit 1; }
