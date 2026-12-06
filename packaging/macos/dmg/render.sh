#!/bin/sh
# Renders background.svg into background.tiff (1x + 2x in one file, so Retina Finder draws it
# sharp). Dev-only (rsvg-convert, macOS tiffutil); the TIFF is committed, builds never run this.
set -eu
cd "$(dirname "$0")"
t=$(mktemp -d)
rsvg-convert -w 640 -h 400 background.svg -o "$t/bg.png"
rsvg-convert -w 1280 -h 800 background.svg -o "$t/bg@2x.png"
tiffutil -cathidpicheck "$t/bg.png" "$t/bg@2x.png" -out background.tiff
rm -rf "$t"
echo "render.sh: ok"
