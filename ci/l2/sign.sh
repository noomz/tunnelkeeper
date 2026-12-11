#!/usr/bin/env bash
# One throwaway self-signed code-signing identity signs the CLI/Daemon and every Engine (V12: same
# leaf; §C.pkg: dev + L2 CI). Usage: ci/l2/sign.sh <keychain-dir> <path=identifier>...
#        ci/l2/sign.sh <keychain-dir> --run <command>...   (runs it with TK_SIGN_IDENTITY + TK_SIGN_KEYCHAIN
#        set to the throwaway identity, e.g. packaging/macos/build.sh in CI; T34)
# Meant for a throwaway machine (Tart VM, hosted runner). TK_L2_KEYCHAIN_SEARCH=1 adds the keychain to the
# user's search list while signing, where codesign finds no identity without it; off by default so a
# maintainer Mac's list is never touched.
set -euo pipefail
kc=$1; shift
mkdir -p "$kc"
ring=$kc/tk.keychain
start=$PWD
cd "$kc"
cat > cs.cnf <<'EOF'
[req]
distinguished_name=dn
x509_extensions=ext
prompt=no
[dn]
CN=tunnelkeeper L2 signer
[ext]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,codeSigning
EOF
# LibreSSL (/usr/bin/openssl) has no -legacy and writes the p12 format `security` reads.
ossl=/usr/bin/openssl
"$ossl" req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 2 -config cs.cnf 2>/dev/null
"$ossl" pkcs12 -export -inkey key.pem -in cert.pem -out id.p12 -passout pass:pw
security delete-keychain "$ring" 2>/dev/null || true
security create-keychain -p kc "$ring"
security unlock-keychain -p kc "$ring"
# New keychains lock after 300 s idle; --run builds for longer than that before the first codesign,
# which then waits for a password nobody can type (hung CI). No timeout, no lock on sleep.
security set-keychain-settings "$ring"
security import id.p12 -k "$ring" -P pw -T /usr/bin/codesign >/dev/null
security set-key-partition-list -S apple-tool:,apple: -s -k kc "$ring" >/dev/null
if [ "${TK_L2_KEYCHAIN_SEARCH:-}" = 1 ]; then
  old=()
  while IFS= read -r l; do old+=("$l"); done < <(security list-keychains -d user | sed 's/^ *"//; s/"$//')
  # An empty list would wipe the user's: refuse.
  [ "${#old[@]}" -gt 0 ] || { echo "sign.sh: empty keychain search list" >&2; exit 1; }
  trap 'security list-keychains -d user -s "${old[@]}"; security delete-keychain "$ring"' EXIT
  security list-keychains -d user -s "$ring" "${old[@]}"
else
  trap 'security delete-keychain "$ring"' EXIT
fi
hash=$("$ossl" x509 -in cert.pem -outform der | shasum -a 1 | cut -d' ' -f1)
if [ "${1:-}" = --run ]; then
  shift
  cd "$start"
  TK_SIGN_IDENTITY=$hash TK_SIGN_KEYCHAIN=$ring "$@"
  exit
fi
for pair in "$@"; do
  codesign -f -s "$hash" --keychain "$ring" --options runtime -i "${pair##*=}" "${pair%=*}"
done
