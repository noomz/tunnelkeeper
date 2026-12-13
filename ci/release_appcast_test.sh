#!/usr/bin/env bash
# Test of the appcast step of packaging/release/publish-local.sh (packaging/release/appcast.sh +
# appcast.py, SPEC §C.pkg, T63). macOS only (hdiutil, PlistBuddy). No network, no keychain: a throwaway
# clone whose origin is a local bare repo (gh-pages seeded with apt/), dmgs made with hdiutil and served
# by a local HTTP server (TK_APPCAST_DOWNLOAD_BASE), gh and Sparkle's generate_keys / sign_update stubbed
# (TK_SPARKLE_BIN). Both overrides are test-only: refused when origin is not a local directory.
#
#   ci/release_appcast_test.sh
# shellcheck disable=SC2015  # "cmd && ok || bad": ok never fails
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
[ "$(uname -s)" = Darwin ] || { echo "release_appcast_test: needs macOS (hdiutil)" >&2; exit 2; }
for t in git python3 hdiutil curl xmllint perl; do command -v "$t" >/dev/null 2>&1 || { echo "release_appcast_test: missing $t" >&2; exit 2; }; done

work=$(mktemp -d)
srv_pid=
trap '[ -z "$srv_pid" ] || kill "$srv_pid" 2>/dev/null; rm -rf "$work"' EXIT
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
export GIT_CONFIG_NOSYSTEM=1 HOME=$work/home
mkdir -p "$HOME"
unset TK_PUBLISH TK_RELEASE_DIR TK_SPARKLE_ACCOUNT TK_APPCAST_NOTES TK_APPCAST_DOWNLOAD_BASE TK_SPARKLE_BIN
fails=0
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fails=$((fails + 1)); }

# Throwaway clone + bare origin; gh-pages already holds the apt repo (every appcast push keeps it).
origin=$work/origin.git
git init -q --bare "$origin"
git -C "$origin" symbolic-ref HEAD refs/heads/main
clone=$work/clone
git init -q "$clone"
git -C "$clone" checkout -q -b main
for f in Cargo.toml packaging/release/assets.sh packaging/release/publish-local.sh packaging/release/appcast.sh \
  packaging/release/appcast.py packaging/macos/sparkle-fetch.sh crates/tunnelkeeper-gui/macos/Info.plist; do
  mkdir -p "$clone/$(dirname "$f")"
  cp -p "$src/$f" "$clone/$f"
done
git -C "$clone" add -A
git -C "$clone" commit -q -m init
git -C "$clone" remote add origin "$origin"
git -C "$clone" push -q origin main
pages=$work/pages
git init -q "$pages"
git -C "$pages" checkout -q -b gh-pages
mkdir -p "$pages/apt/dists"
echo apt >"$pages/apt/dists/keep"
: >"$pages/.nojekyll"
git -C "$pages" add -A
git -C "$pages" commit -q -m "apt repo: update"
git -C "$pages" push -q "$origin" gh-pages
pl_script=$clone/packaging/release/publish-local.sh
v=$(awk -F'"' '/^\[/ { s = ($0 == "[workspace.package]") } s && /^version *=/ { print $2; exit }' "$clone/Cargo.toml")
tag=v$v
plist=$clone/crates/tunnelkeeper-gui/macos/Info.plist
prod_key=$(/usr/libexec/PlistBuddy -c 'Print :SUPublicEDKey' "$plist")
feed_url=$(/usr/libexec/PlistBuddy -c 'Print :SUFeedURL' "$plist")

# gh stub: logs every call; release view prints "<isDraft>\t<publishedAt>" (what its --jq prints).
mkdir -p "$work/bin" "$work/sparkle"
cat >"$work/bin/gh" <<'EOF'
#!/bin/sh
echo "$*" >>"$FAKE_GH_LOG"
case "$1 $2" in
  "attestation verify") exit 0 ;;
  "api repos/noomz/tunnelkeeper/commits/refs/tags/"*) echo 0123456789abcdef0123456789abcdef01234567; exit 0 ;;
  "release view") printf '%s\t%s\n' "${FAKE_GH_DRAFT:-false}" 2026-12-12T10:00:00Z; exit 0 ;;
esac
echo "gh stub: unexpected call: $*" >&2
exit 9
EOF
# Sparkle stubs: acct-prod holds the tracked SUPublicEDKey, acct-test another key. The "signature" is a
# hash of account + file bytes, 64 bytes in base64 like Ed25519 (deterministic too); --verify recomputes
# it. FAKE_SIGN_ERROR=1: prints an error on stdout and exits 0, as sign_update does when the keychain
# blocks it.
cat >"$work/sparkle/generate_keys" <<'EOF'
#!/bin/sh
echo "generate_keys $*" >>"$FAKE_SPARKLE_LOG"
[ $# = 3 ] && [ "$1 $3" = "--account -p" ] || exit 64
case $2 in acct-prod) echo "$FAKE_PROD_KEY" ;; acct-test) echo Te6testkeyTe6testkeyTe6testkeyTe6testkey000= ;; *) exit 1 ;; esac
EOF
cat >"$work/sparkle/sign_update" <<'EOF'
#!/bin/sh
echo "sign_update $*" >>"$FAKE_SPARKLE_LOG"
[ "$1" = --account ] || exit 64
[ -z "$FAKE_SIGN_ERROR" ] || { echo "ERROR! The operating system has blocked access to the Keychain."; exit 0; }
sig() { { printf '%s:' "$1"; cat "$2"; } | shasum -a 512 | cut -d' ' -f1 | xxd -r -p | base64; }
case $3 in
  -p) [ $# = 4 ] || exit 64; sig "$2" "$4" ;;
  --verify) [ $# = 5 ] && [ "$(sig "$2" "$4")" = "$5" ] ;;
  *) exit 64 ;;
esac
EOF
chmod +x "$work/bin/gh" "$work/sparkle/generate_keys" "$work/sparkle/sign_update"
export FAKE_GH_LOG=$work/gh.log FAKE_SPARKLE_LOG=$work/sparkle.log FAKE_PROD_KEY=$prod_key FAKE_SIGN_ERROR=
sigof() { { printf 'acct-prod:'; cat "$1"; } | shasum -a 512 | cut -d' ' -f1 | xxd -r -p | base64; }

# mkdmg <out> <CFBundleVersion> <short version> [extra]: a dmg holding Tunnelkeeper.app's Info.plist.
mkdmg() {
  local d=$work/dmgsrc
  rm -rf "$d"
  mkdir -p "$d/Tunnelkeeper.app/Contents"
  cat >"$d/Tunnelkeeper.app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleVersion</key><string>$2</string>
<key>CFBundleShortVersionString</key><string>$3</string>
<key>LSMinimumSystemVersion</key><string>26.0</string>
</dict></plist>
EOF
  [ -z "${4:-}" ] || echo "$4" >"$d/Tunnelkeeper.app/Contents/extra"
  rm -f "$1"
  hdiutil create -quiet -srcfolder "$d" -volname Tunnelkeeper -format UDZO -ov "$1"
}
# mkrel <version> <dir> <dmg>: the release set + SHA256SUMS (assets.sh final) around that dmg.
mkrel() {
  local r=$2 a
  rm -rf "$r"
  mkdir -p "$r"
  for a in amd64 arm64; do
    echo "deb $a" >"$r/tunnelkeeper_$1_$a.deb"
    echo "gui $a" >"$r/tunnelkeeper-gui_$1_$a.deb"
    echo "tar $a" >"$r/tunnelkeeper-$1-linux-$a.tar.gz"
  done
  cp "$3" "$r/Tunnelkeeper-$1-arm64.dmg"
  echo src >"$r/tunnelkeeper-$1-engine-sources.tar.gz"
  echo lic >"$r/THIRD-PARTY-LICENSES"
  "$clone/packaging/release/assets.sh" final "$1" "$r" >/dev/null
}
# serve <version> <file|none>: what the local "release URL" of that version answers.
srv=$work/srv
serve() {
  rm -rf "$srv/v$1"
  mkdir -p "$srv/v$1"
  [ "$2" = none ] || cp "$2" "$srv/v$1/Tunnelkeeper-$1-arm64.dmg"
}

mkdmg "$work/a.dmg" "$v" "$v"
mkrel "$v" "$work/rel" "$work/a.dmg"
serve "$v" "$work/a.dmg"
# The port file appears (by rename) only once the socket listens: no log parsing, no start race.
# Requests are logged to http.log (stderr) as http.server does.
python3 -I -u -c '
import functools, http.server, os, sys
d, out = sys.argv[1], sys.argv[2]
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(http.server.SimpleHTTPRequestHandler, directory=d))
with open(out + ".tmp", "w") as f:
    f.write(str(s.server_address[1]))
os.rename(out + ".tmp", out)
s.serve_forever()
' "$srv" "$work/port" >"$work/http.log" 2>&1 &
srv_pid=$!
port=
for _ in $(seq 300); do # 30 s: a cold hosted runner can take seconds to start python
  [ ! -s "$work/port" ] || { port=$(cat "$work/port"); break; }
  kill -0 "$srv_pid" 2>/dev/null || break
  sleep 0.1
done
[ -n "$port" ] || { echo "release_appcast_test: HTTP server did not start" >&2; cat "$work/http.log" >&2; exit 2; }
base=http://127.0.0.1:$port
printf -- '- Fixes the tray icon & menu <on> Debian.\n\n* Faster connect.\n' >"$work/notes"

pl() { # publish-local.sh <tag> appcast; env ACCT, NOTES, REL, TAG override the defaults; log in $work/pl.log
  : >"$FAKE_GH_LOG"
  : >"$FAKE_SPARKLE_LOG"
  env -u CI -u GITHUB_ACTIONS -u GITHUB_REPOSITORY PATH="$work/bin:$PATH" TK_RELEASE_DIR="${REL:-$work/rel}" \
    TK_APPCAST_DOWNLOAD_BASE="$base" TK_SPARKLE_BIN="$work/sparkle" TK_SPARKLE_ACCOUNT="${ACCT-acct-prod}" \
    TK_APPCAST_NOTES="${NOTES-$work/notes}" "$pl_script" "${TAG:-$tag}" appcast >"$work/pl.log" 2>&1
}
pages_rev() { git -C "$origin" rev-parse refs/heads/gh-pages; }
feed() { git -C "$origin" cat-file blob refs/heads/gh-pages:appcast.xml; }
xp() { xmllint --xpath "$1" - 2>/dev/null; } # stdin: feed
refused() { # <check> <log substring> [VAR=value...]: fails, log names why, gh-pages unchanged
  local name=$1 want=$2 before rc=0 a
  shift 2
  before=$(pages_rev)
  ( for a in "$@"; do export "${a?}"; done; pl ) || rc=$?
  if [ "$rc" = 0 ]; then bad "$name (passed)"; cat "$work/pl.log"; return; fi
  grep -qF -- "$want" "$work/pl.log" && [ "$(pages_rev)" = "$before" ] && ok "$name" \
    || { bad "$name (want '$want', gh-pages unchanged)"; cat "$work/pl.log"; }
}

# 1. Refused before anything is fetched or signed.
refused "no TK_SPARKLE_ACCOUNT refused" "TK_SPARKLE_ACCOUNT (Sparkle key account in the login keychain) is not set" ACCT=
refused "no TK_APPCAST_NOTES refused" "TK_APPCAST_NOTES (release notes file, one note per line) is not set" NOTES=
printf '\n  \n- \n' >"$work/empty-notes"
refused "release notes with no note refused" "no notes (one per line)" NOTES="$work/empty-notes"
seq 21 | sed 's/^/note /' >"$work/many-notes"
refused "21 notes refused (the GUI shows 20)" "21 notes, at most 20" NOTES="$work/many-notes"
refused "account whose key is not SUPublicEDKey (test key) refused" "is not SUPublicEDKey in crates/tunnelkeeper-gui/macos/Info.plist (test key?)" ACCT=acct-test
! grep -q "GET /$tag/" "$work/http.log" && ! grep -q '^sign_update' "$FAKE_SPARKLE_LOG" && [ ! -s "$FAKE_GH_LOG" ] \
  && ok "  ... before gh, any download or signing" || bad "  ... something ran: $(cat "$FAKE_GH_LOG" "$FAKE_SPARKLE_LOG")"
git -C "$clone" remote set-url origin https://github.com/noomz/tunnelkeeper.git
refused "test-only overrides refused with a network origin" "are test-only; origin https://github.com/noomz/tunnelkeeper.git is not a local directory"
[ ! -s "$FAKE_GH_LOG" ] && [ ! -s "$FAKE_SPARKLE_LOG" ] && ok "  ... before gh or Sparkle tools run" || bad "  ... something ran"
git -C "$clone" remote set-url origin "$origin"
refused "draft release refused" "release $tag is still a draft" FAKE_GH_DRAFT=true

# 2. The release URL must serve exactly the SHA256SUMS bytes, with the right bundle versions.
serve "$v" none
refused "dmg missing at the release URL refused" "download of $base/$tag/Tunnelkeeper-$v-arm64.dmg failed: feed unchanged"
mkdmg "$work/b.dmg" "$v" "$v" other-build
serve "$v" "$work/b.dmg"
refused "dmg at the release URL not the SHA256SUMS bytes refused" "SHA256SUMS says $(shasum -a 256 "$work/a.dmg" | cut -d' ' -f1): feed unchanged"
! grep -q '^sign_update' "$FAKE_SPARKLE_LOG" && ok "  ... never signed" || bad "  ... signed anyway"
mkdmg "$work/c.dmg" 1 "$v"
mkrel "$v" "$work/rel-c" "$work/c.dmg"
serve "$v" "$work/c.dmg"
refused "CFBundleVersion other than the version refused (Sparkle compares it)" "has CFBundleVersion '1', CFBundleShortVersionString '$v'; both must be $v" REL="$work/rel-c"
serve "$v" "$work/a.dmg"
refused "sign_update error on stdout with exit 0 refused" "sign_update printed no Ed25519 signature: ERROR! The operating system has blocked access to the Keychain." FAKE_SIGN_ERROR=1

# 3. Dry run: the diff shows the signed item; nothing pushed.
rev0=$(pages_rev)
size=$(wc -c <"$work/a.dmg" | tr -d ' ')
sig=$(sigof "$work/a.dmg")
enc="<enclosure url=\"$base/$tag/Tunnelkeeper-$v-arm64.dmg\" length=\"$size\" type=\"application/octet-stream\" sparkle:edSignature=\"$sig\"/>"
if pl && grep -qF "+      $enc" "$work/pl.log" && grep -qF 'dry run: nothing pushed' "$work/pl.log" && [ "$(pages_rev)" = "$rev0" ]; then
  ok "dry run: diff shows the enclosure (release URL, length, signature of the served bytes), nothing pushed"
else bad "dry run"; cat "$work/pl.log"; fi

# 4. TK_PUBLISH=1: appcast.xml at the gh-pages root, apt/ kept, a fast-forward commit.
if TK_PUBLISH=1 pl && [ "$(git -C "$origin" rev-parse 'refs/heads/gh-pages^')" = "$rev0" ]; then
  ok "TK_PUBLISH=1: pushed as a child of the published gh-pages (no force)"
else bad "TK_PUBLISH=1"; cat "$work/pl.log"; fi
feed >"$work/feed1.xml" || true
xmllint --noout "$work/feed1.xml" 2>/dev/null && ok "  ... appcast.xml is well-formed XML" || bad "  ... appcast.xml not XML"
[ "$(git -C "$origin" cat-file blob refs/heads/gh-pages:apt/dists/keep)" = apt ] \
  && [ "$(git -C "$origin" ls-tree --name-only refs/heads/gh-pages | tr '\n' ' ')" = ".nojekyll appcast.xml apt " ] \
  && ok "  ... gh-pages: apt/ and .nojekyll kept, appcast.xml added, nothing else" || bad "  ... gh-pages tree: $(git -C "$origin" ls-tree --name-only refs/heads/gh-pages | tr '\n' ' ')"
item() { xp "string((//item)[$1]/*[local-name()='$2'])" <"$3"; }
[ "$(grep -c '<enclosure ' "$work/feed1.xml")" = 1 ] && grep -qF "      $enc" "$work/feed1.xml" \
  && [ "$(item 1 version "$work/feed1.xml")" = "$v" ] && [ "$(item 1 shortVersionString "$work/feed1.xml")" = "$v" ] \
  && [ "$(item 1 minimumSystemVersion "$work/feed1.xml")" = 26.0 ] \
  && [ "$(item 1 pubDate "$work/feed1.xml")" = "Sat, 12 Dec 2026 10:00:00 +0000" ] \
  && [ "$(xp 'string(/rss/channel/link)' <"$work/feed1.xml")" = "$feed_url" ] \
  && ok "  ... one item: sparkle:version = CFBundleVersion, short version, minimumSystemVersion from the bundle, pubDate = publishedAt, link = SUFeedURL" \
  || { bad "  ... item fields"; cat "$work/feed1.xml"; }
want_desc='<ul><li>Fixes the tray icon &amp; menu &lt;on&gt; Debian.</li><li>Faster connect.</li></ul>'
[ "$(item 1 description "$work/feed1.xml")" = "$want_desc" ] && ok "  ... notes: one <li> per line, bullets dropped, text escaped" \
  || bad "  ... description: $(item 1 description "$work/feed1.xml")"
grep -q '^sign_update --account acct-prod -p ' "$FAKE_SPARKLE_LOG" && grep -q '^sign_update --account acct-prod --verify ' "$FAKE_SPARKLE_LOG" \
  && ! grep -qE ' (-x|-f|-s|--ed-key-file)( |$)' "$FAKE_SPARKLE_LOG" \
  && ok "  ... signed from the keychain account, signature verified; no key file or exported key" || { bad "  ... Sparkle calls"; cat "$FAKE_SPARKLE_LOG"; }

# 5. Same version + bytes again: converges (no second enclosure, no commit). New notes: only they change.
rev1=$(pages_rev)
if TK_PUBLISH=1 pl && grep -qF 'already holds this item: nothing to push' "$work/pl.log" && [ "$(pages_rev)" = "$rev1" ]; then
  ok "same version + bytes again: nothing to push, gh-pages unchanged"
else bad "re-run same build"; cat "$work/pl.log"; fi
printf 'Faster connect.\nUpdates in Settings.\n' >"$work/notes2"
if NOTES=$work/notes2 TK_PUBLISH=1 pl && feed >"$work/feed2.xml" && [ "$(pages_rev)" != "$rev1" ] \
  && [ "$(grep -c '<enclosure ' "$work/feed2.xml")" = 1 ] && grep -qF "      $enc" "$work/feed2.xml" \
  && [ "$(item 1 pubDate "$work/feed2.xml")" = "Sat, 12 Dec 2026 10:00:00 +0000" ] \
  && [ "$(item 1 description "$work/feed2.xml")" = '<ul><li>Faster connect.</li><li>Updates in Settings.</li></ul>' ]; then
  ok "same build, new notes: notes replaced, enclosure + date kept, still one item"
else bad "same build, new notes"; cat "$work/pl.log"; fi

# 6. Same version, other bytes (duplicate build): refused, feed unchanged.
mkrel "$v" "$work/rel-b" "$work/b.dmg"
serve "$v" "$work/b.dmg"
refused "same version, other build refused" "already holds version $v with another build" TK_PUBLISH=1 REL="$work/rel-b"
serve "$v" "$work/a.dmg"

# 7. Next version: newest item first, the earlier one kept as it was.
v2=$(echo "$v" | awk -F. '{ print $1 "." $2 "." $3 + 1 }')
perl -0pi -e 's/(\[workspace\.package\][^\[]*?\nversion = )"\Q'"$v"'\E"/$1"'"$v2"'"/' "$clone/Cargo.toml"
git -C "$clone" commit -q -am "version $v2"
mkdmg "$work/d.dmg" "$v2" "$v2"
mkrel "$v2" "$work/rel2" "$work/d.dmg"
serve "$v2" "$work/d.dmg"
if TAG=v$v2 REL=$work/rel2 TK_PUBLISH=1 pl && feed >"$work/feed3.xml" && [ "$(grep -c '<enclosure ' "$work/feed3.xml")" = 2 ] \
  && [ "$(item 1 version "$work/feed3.xml")" = "$v2" ] && [ "$(item 2 version "$work/feed3.xml")" = "$v" ] \
  && grep -qF "      $enc" "$work/feed3.xml"; then
  ok "next version $v2: two items, newest first, $v unchanged"
else bad "next version"; cat "$work/pl.log"; fi

# 8. A feed item this script did not write: refused, never rewritten.
git -C "$pages" pull -q "$origin" gh-pages
printf '<rss version="2.0"><channel><title>x</title><item><title>hand made</title></item></channel></rss>\n' >"$pages/appcast.xml"
git -C "$pages" commit -q -am "hand edit"
git -C "$pages" push -q "$origin" gh-pages
refused "feed item not written by this script refused" "not written by this script, fix appcast.xml by hand" TK_PUBLISH=1 TAG="v$v2" REL="$work/rel2"

[ "$fails" = 0 ] || { echo "release_appcast_test: $fails failed"; exit 1; }
echo "release_appcast_test: all passed"
