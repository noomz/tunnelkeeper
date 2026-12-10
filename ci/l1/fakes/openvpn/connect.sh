#!/bin/sh
# client-connect: echo <addr> > /fake/next-ip makes the next connect push that
# address and one more DNS server (V41: push changed on restart).
[ -e /fake/next-ip ] || exit 0
printf 'ifconfig-push %s 255.255.255.0\npush "dhcp-option DNS 10.8.0.54"\n' "$(cat /fake/next-ip)" > "$1"
