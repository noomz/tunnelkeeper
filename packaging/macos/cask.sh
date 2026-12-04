#!/usr/bin/env bash
# Stamps Casks/tunnelkeeper.rb with the version + sha256 of a built dmg (SPEC §C.pkg, T34; T36 runs it
# on the release dmg). Usage: packaging/macos/cask.sh <Tunnelkeeper-<version>-arm64.dmg>
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
dmg=${1:?usage: $0 <Tunnelkeeper-<version>-arm64.dmg>}
name=$(basename "$dmg")
version=${name#Tunnelkeeper-}
version=${version%-arm64.dmg}
[ "$name" = "Tunnelkeeper-$version-arm64.dmg" ] && [ -n "$version" ] || { echo "cask.sh: unexpected name $name" >&2; exit 2; }
sum=$(shasum -a 256 "$dmg" | cut -d' ' -f1)
cask=$repo/Casks/tunnelkeeper.rb
sed -i '' -e "s/^  version \".*\"$/  version \"$version\"/" -e "s/^  sha256 \".*\"$/  sha256 \"$sum\"/" "$cask"
grep -q "^  version \"$version\"$" "$cask" && grep -q "^  sha256 \"$sum\"$" "$cask" \
  || { echo "cask.sh: stamping failed" >&2; exit 1; }
echo "cask.sh: $cask = $version $sum"
