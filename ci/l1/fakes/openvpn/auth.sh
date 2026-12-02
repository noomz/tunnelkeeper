#!/bin/sh
# auth-user-pass-verify via-file: $1 = username line, password line.
user=$(sed -n 1p "$1")
pass=$(sed -n 2p "$1")
echo "$user" >> /fake/attempts
if [ -e /fake/reject-next ]; then
  rm -f /fake/reject-next
  exit 1
fi
[ "$user" = "$(sed -n 1p /fake/creds)" ] && [ "$pass" = "$(sed -n 2p /fake/creds)" ]
