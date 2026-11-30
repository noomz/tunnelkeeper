#!/usr/bin/env bash
# Build tools for engines/build.sh in a clean ubuntu:24.04 (container, as root). No library -dev
# packages: every dep is built static from engines.lock, so nothing from the system leaks in.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends build-essential pkg-config perl curl ca-certificates \
  gpgv bzip2 xz-utils autoconf automake libtool patch git python3
# python3: strongSwan resolves static plugin constructors at build time (monolithic static).
