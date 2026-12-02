#!/bin/sh
# Waits for the L1 harness to wire gw0, then hands over to the image's entrypoint.
while [ ! -e /tk-l1-net-ready ]; do sleep 0.2; done
exec /docker-entrypoint.sh "$@"
