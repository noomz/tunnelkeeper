#!/usr/bin/env bash
# Build deps for tunnelkeeper-gui (Tauri 2) on Ubuntu 24.04 runners.
set -euo pipefail
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev
