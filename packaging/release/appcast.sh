# shellcheck shell=bash disable=SC2154  # repo, work, dry, gh_repo, tag, v: set by publish-local.sh
# Sourced by packaging/release/publish-local.sh only (step appcast, SPEC §C.pkg, T63): never run on its own,
# so the dmg it signs is always the one whose SHA256SUMS line publish-local.sh has checked against the
# release workflow's attestation. Uses publish-local's repo, work, dry, gh_repo, tag, v, log, die.
#
#   appcast_check            requirements, before anything runs: macOS tools, TK_SPARKLE_ACCOUNT whose
#                            public key is SUPublicEDKey in crates/tunnelkeeper-gui/macos/Info.plist (a
#                            test key never signs the feed), TK_APPCAST_NOTES (appcast.py notes)
#   appcast_publish <sums>   the release is published (its publishedAt = pubDate); the dmg is fetched
#                            from the versioned release URL Sparkle will use and must equal its line in
#                            <sums>; mounted read-only, its Info.plist gives sparkle:version
#                            (CFBundleVersion), shortVersionString, minimumSystemVersion; sign_update
#                            signs those bytes (key from the login keychain, never on disk) and --verify
#                            checks the signature; appcast.py merges the item into gh-pages appcast.xml;
#                            the diff is shown; pushed (no force, only appcast.xml changes) with
#                            TK_PUBLISH=1. Same build again → nothing to push; same build, new notes →
#                            notes replaced; same version, other build → refused, feed unchanged.
#
# Env: TK_SPARKLE_ACCOUNT        login keychain account of the Sparkle key (never written in tracked files)
#      TK_APPCAST_NOTES          release notes file: plain text, one note per line
#      TK_APPCAST_DOWNLOAD_BASE  test only: base URL instead of https://github.com/<repo>/releases/download
#      TK_SPARKLE_BIN            test only: dir with generate_keys + sign_update instead of the pinned Sparkle
# The two test-only variables are refused unless origin is a local directory: they never shape a feed
# pushed to a network remote.

appcast_plist=crates/tunnelkeeper-gui/macos/Info.plist
appcast_mnt=
appcast_sparkle=

appcast_check() {
  local t origin key want
  [ "$(uname -s)" = Darwin ] || die "appcast step: needs macOS (login keychain, hdiutil): $0 $tag appcast"
  for t in curl hdiutil python3 /usr/libexec/PlistBuddy; do
    command -v "$t" >/dev/null 2>&1 || die "appcast step: no $t"
  done
  [ -n "${TK_SPARKLE_ACCOUNT:-}" ] || die "appcast step: TK_SPARKLE_ACCOUNT (Sparkle key account in the login keychain) is not set"
  [ -n "${TK_APPCAST_NOTES:-}" ] || die "appcast step: TK_APPCAST_NOTES (release notes file, one note per line) is not set"
  python3 -I "$repo/packaging/release/appcast.py" notes "$TK_APPCAST_NOTES" >"$work/appcast-notes" \
    || die "appcast step: release notes refused (TK_APPCAST_NOTES)"
  if [ -n "${TK_APPCAST_DOWNLOAD_BASE:-}${TK_SPARKLE_BIN:-}" ]; then
    origin=$(git -C "$repo" remote get-url origin) || die "appcast step: no origin remote"
    case $origin in file://*) origin=${origin#file://} ;; esac
    [ -d "$origin" ] || die "appcast step: TK_APPCAST_DOWNLOAD_BASE / TK_SPARKLE_BIN are test-only; origin $origin is not a local directory"
  fi
  if [ -n "${TK_SPARKLE_BIN:-}" ]; then
    appcast_bin=$TK_SPARKLE_BIN
  else
    # shellcheck source=packaging/macos/sparkle-fetch.sh
    . "$repo/packaging/macos/sparkle-fetch.sh"
    appcast_sparkle=$(sparkle_dir) || exit 1
    appcast_bin=$appcast_sparkle/bin
  fi
  want=$(/usr/libexec/PlistBuddy -c 'Print :SUPublicEDKey' "$repo/$appcast_plist") || die "no SUPublicEDKey in $appcast_plist"
  appcast_feed_url=$(/usr/libexec/PlistBuddy -c 'Print :SUFeedURL' "$repo/$appcast_plist") || die "no SUFeedURL in $appcast_plist"
  key=$("$appcast_bin/generate_keys" --account "$TK_SPARKLE_ACCOUNT" -p) \
    || die "appcast step: no Sparkle key for TK_SPARKLE_ACCOUNT in the login keychain"
  [ "$key" = "$want" ] || die "appcast step: the Sparkle key of TK_SPARKLE_ACCOUNT is not SUPublicEDKey in $appcast_plist (test key?): it never signs the feed"
}

# Unmounts the dmg and removes the unpacked Sparkle (publish-local's EXIT trap calls it too).
appcast_cleanup() {
  if [ -n "$appcast_mnt" ]; then
    hdiutil detach -quiet "$appcast_mnt" >/dev/null 2>&1 || hdiutil detach -quiet -force "$appcast_mnt" >/dev/null 2>&1 || true
  fi
  appcast_mnt=
  [ -z "$appcast_sparkle" ] || rm -rf "$appcast_sparkle"
  appcast_sparkle=
}

appcast_publish() {
  local sums=$1 name base url want got dmg info rel published bver sver minos sig len rc remote rev old
  name=Tunnelkeeper-$v-arm64.dmg
  rel=$(gh release view "$tag" -R "$gh_repo" --json isDraft,publishedAt --jq '[.isDraft, .publishedAt] | @tsv') \
    || die "appcast: no release $tag on $gh_repo"
  [ "${rel%%$'\t'*}" = false ] || die "appcast: release $tag is still a draft: the feed points at published releases only"
  published=${rel#*$'\t'}

  # The bytes Sparkle will download: the versioned release URL, equal to the attested SHA256SUMS line.
  want=$(awk -v n="$name" '$2 == n || $2 == "*" n { print $1; c++ } END { exit c != 1 }' "$sums") \
    || die "appcast: SHA256SUMS has no single line for $name"
  base=${TK_APPCAST_DOWNLOAD_BASE:-https://github.com/$gh_repo/releases/download}
  url=$base/$tag/$name
  dmg=$work/appcast-$name
  log "appcast: fetch $url"
  if [ -n "${TK_APPCAST_DOWNLOAD_BASE:-}" ]; then
    curl -fsSL -o "$dmg" "$url" || die "appcast: download of $url failed: feed unchanged"
  else
    curl -fsSL --proto =https --proto-redir =https --retry 3 -o "$dmg" "$url" || die "appcast: download of $url failed: feed unchanged"
  fi
  got=$(shasum -a 256 "$dmg" | cut -d' ' -f1)
  [ "$got" = "$want" ] || die "appcast: $url has sha256 $got, SHA256SUMS says $want: feed unchanged"
  len=$(wc -c <"$dmg" | tr -d ' ')

  # Version fields from the bundle itself: Sparkle compares sparkle:version with CFBundleVersion.
  appcast_mnt=$work/appcast-mnt
  mkdir -p "$appcast_mnt"
  hdiutil attach -readonly -nobrowse -noautoopen -mountpoint "$appcast_mnt" "$dmg" >/dev/null \
    || { appcast_mnt=; die "appcast: cannot mount $name"; }
  info=$appcast_mnt/Tunnelkeeper.app/Contents/Info.plist
  bver=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$info" 2>/dev/null) || bver=
  sver=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$info" 2>/dev/null) || sver=
  minos=$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$info" 2>/dev/null) || minos=
  hdiutil detach -quiet "$appcast_mnt" >/dev/null 2>&1 && appcast_mnt=
  [ "$bver" = "$v" ] && [ "$sver" = "$v" ] \
    || die "appcast: Tunnelkeeper.app in $name has CFBundleVersion '$bver', CFBundleShortVersionString '$sver'; both must be $v"
  [[ $minos =~ ^[0-9]+(\.[0-9]+)*$ ]] || die "appcast: Tunnelkeeper.app in $name has LSMinimumSystemVersion '$minos'"

  log "appcast: sign $name (TK_SPARKLE_ACCOUNT, login keychain)"
  # sign_update can print an error on stdout and still exit 0 (keychain access blocked): only an Ed25519
  # signature (64 bytes, base64) counts.
  sig=$("$appcast_bin/sign_update" --account "$TK_SPARKLE_ACCOUNT" -p "$dmg") || die "appcast: sign_update failed: $sig"
  [[ $sig =~ ^[A-Za-z0-9+/]{86}==$ ]] || die "appcast: sign_update printed no Ed25519 signature: $sig"
  "$appcast_bin/sign_update" --account "$TK_SPARKLE_ACCOUNT" --verify "$dmg" "$sig" >/dev/null 2>&1 \
    || die "appcast: the signature sign_update made does not verify"

  # gh-pages as publish.sh reads it: ls-remote decides whether it exists, any failure aborts.
  remote=$(git -C "$repo" remote get-url origin)
  rc=0
  git -C "$repo" ls-remote --exit-code origin refs/heads/gh-pages >/dev/null || rc=$?
  case $rc in
    0)
      git -C "$repo" fetch -q --no-tags origin refs/heads/gh-pages || die "appcast: fetching gh-pages from $remote failed"
      rev=$(git -C "$repo" rev-parse --verify 'FETCH_HEAD^{commit}')
      ;;
    2) rev= ;;
    *) die "appcast: git ls-remote $remote failed (exit $rc): cannot tell whether gh-pages exists" ;;
  esac
  old=-
  if [ -n "$rev" ] && git -C "$repo" cat-file -e "$rev:appcast.xml" 2>/dev/null; then
    old=$work/appcast-published.xml
    git -C "$repo" cat-file blob "$rev:appcast.xml" >"$old"
  fi
  rc=0
  python3 -I "$repo/packaging/release/appcast.py" merge "$old" "$work/appcast.xml" --feed-url "$appcast_feed_url" \
    --version "$bver" --short "$sver" --min "$minos" --date "$published" --url "$url" --length "$len" \
    --signature "$sig" --notes "$TK_APPCAST_NOTES" >&2 || rc=$?
  case $rc in
    0) ;;
    3) log "appcast: gh-pages appcast.xml already holds this item: nothing to push"; return 0 ;;
    *) die "appcast: feed unchanged (appcast.py exit $rc)" ;;
  esac
  echo "publish-local: appcast.xml on gh-pages ${rev:-(new branch)}, diff:"
  if [ "$old" = - ]; then diff -u /dev/null "$work/appcast.xml" || true; else diff -u "$old" "$work/appcast.xml" || true; fi
  if [ -n "$dry" ]; then
    log "appcast: dry run: nothing pushed"
    return 0
  fi

  # The commit is built in a temporary index: only appcast.xml changes; the checkout is not touched.
  mkdir -p "$work/appcast-stage"
  cp "$work/appcast.xml" "$work/appcast-stage/appcast.xml"
  (
    export GIT_INDEX_FILE=$work/appcast-index
    if [ -n "$rev" ]; then git -C "$repo" read-tree "$rev"; else
      git -C "$repo" read-tree --empty
      : >"$work/appcast-stage/.nojekyll"
      git -C "$repo" --work-tree="$work/appcast-stage" add -f -- .nojekyll
    fi
    git -C "$repo" --work-tree="$work/appcast-stage" add -f -- appcast.xml
    new_tree=$(git -C "$repo" write-tree)
    commit=$(git -C "$repo" commit-tree "$new_tree" ${rev:+-p "$rev"} -m "appcast: Tunnelkeeper $v")
    git -C "$repo" push -q origin "$commit:refs/heads/gh-pages"
    echo "publish-local: appcast pushed $commit to $remote gh-pages"
  ) || die "appcast: push to gh-pages failed (never forced: gh-pages moved meanwhile? run again)"
}
