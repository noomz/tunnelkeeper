#!/bin/sh
# Fresh EC PKI per container; credentials from FAKE_USER / FAKE_PASS.
# /fake/attempts: one line per auth attempt. touch /fake/reject-next: the next attempt fails.
set -eu
cd /fake
mkdir -p pki
cd pki
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt \
  -days 2 -subj /CN=tk-l1-ca 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key -out server.csr \
  -subj /CN=server 2>/dev/null
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' > ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt \
  -days 2 -extfile ext 2>/dev/null
cd /fake
printf '%s\n%s\n' "${FAKE_USER:-alice}" "${FAKE_PASS:-l1-pass}" > creds
: > attempts
exec openvpn --config /fake/server.conf "$@"
