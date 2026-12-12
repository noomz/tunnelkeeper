#!/bin/sh
# Renders every icon the app ships from icons/src (T47). Dev-only: needs rsvg-convert (librsvg)
# and, for icon.icns, macOS iconutil. Outputs are committed; builds never run this.
#   app.svg        the app icon (one simple silhouette, so one master serves every size)
#   tray-*.svg     22 pt tray glyphs; *_template = macOS template images (black + alpha only)
#   notify-*.svg   notification pictures per outcome (T55): macOS attachment, Linux icon
set -eu
cd "$(dirname "$0")"
command -v rsvg-convert >/dev/null || { echo "render.sh: rsvg-convert missing (brew install librsvg)" >&2; exit 1; }
png() { rsvg-convert -w "$2" -h "$2" "src/$1.svg" -o "$3"; }

# Linux hicolor sizes + Tauri bundle list (packaging/linux/build.sh stages icons/*.png by pixel size).
png app 16 16x16.png
png app 32 32x32.png
png app 48 48x48.png
png app 64 64x64.png
png app 128 128x128.png
png app 256 128x128@2x.png
png app 512 icon.png

for s in idle connecting up needs_input; do
  png "tray-$s" 44 "tray/$s.png"
  png "tray-${s}_template" 44 "tray/${s}_template.png"
done

for s in progress success failure; do
  png "notify-$s" 128 "notify/$s.png"
done

# The window header icon (48 pt @2x).
png app 96 ../ui/app-icon.png

# Settings › Updates card (T61, 52 pt @2x): up to date / an update is out.
png notify-success 104 ../ui/badge-ok.png
png notify-progress 104 ../ui/badge-new.png

if command -v iconutil >/dev/null; then
  set_=$(mktemp -d)/icon.iconset
  mkdir -p "$set_"
  png app 16 "$set_/icon_16x16.png"
  png app 32 "$set_/icon_16x16@2x.png"
  png app 32 "$set_/icon_32x32.png"
  png app 64 "$set_/icon_32x32@2x.png"
  png app 128 "$set_/icon_128x128.png"
  png app 256 "$set_/icon_128x128@2x.png"
  png app 256 "$set_/icon_256x256.png"
  png app 512 "$set_/icon_256x256@2x.png"
  png app 512 "$set_/icon_512x512.png"
  png app 1024 "$set_/icon_512x512@2x.png"
  iconutil -c icns "$set_" -o icon.icns
  rm -rf "$(dirname "$set_")"
else
  echo "render.sh: iconutil missing (not macOS): icon.icns left as is" >&2
fi
echo "render.sh: ok"
