#!/bin/sh
# Keys A and B; certs A1 + A2 (same key A, different certs) and B1. /fake/pin-a = SPKI SHA-256 of A.
# Test CA (/fake/ca.crt) and C1 = its leaf on key C (T38: trust without pin = --cafile).
#   8443 GP on A1   8444 GP on A2   8445 GP on B1   8446 GP on C1   9443 Fortinet on A1
set -eu
# The fakes name their bind address as the gateway: bind the veth address (gw0 10.231.0.1),
# which exists once the harness has wired it.
while [ ! -e /tk-l1-net-ready ]; do sleep 0.2; done
cd /fake
for k in a b c ca; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$k.key" 2>/dev/null
done
cert() { # name key days
  openssl req -x509 -new -key "$2.key" -out "$1.crt" -days "$3" -subj /CN=gw.l1.test \
    -addext subjectAltName=IP:10.231.0.1 2>/dev/null
}
cert a1 a 2
cert a2 a 3
cert b1 b 2
openssl req -x509 -new -key ca.key -out ca.crt -days 2 -subj "/CN=tk-l1 test CA" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
openssl req -new -key c.key -subj /CN=gw.l1.test -addext subjectAltName=IP:10.231.0.1 2>/dev/null \
  | openssl x509 -req -CA ca.crt -CAkey ca.key -out c1.crt -days 2 -copy_extensions copy 2>/dev/null
openssl pkey -in a.key -pubout -outform DER | sha256sum | cut -d' ' -f1 > pin-a
ip=10.231.0.1
python3 fake-gp-server.py $ip 8443 a1.crt a.key > gp-a1.log 2>&1 &
python3 fake-gp-server.py $ip 8444 a2.crt a.key > gp-a2.log 2>&1 &
python3 fake-gp-server.py $ip 8445 b1.crt b.key > gp-b1.log 2>&1 &
python3 fake-gp-server.py $ip 8446 c1.crt c.key > gp-c1.log 2>&1 &
python3 fake-fortinet-server.py $ip 9443 a1.crt a.key > forti.log 2>&1 &
python3 - <<'EOF'
import socket, time
for port in (8443, 8444, 8445, 8446, 9443):
    for _ in range(100):
        try:
            socket.create_connection(("10.231.0.1", port), 0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    else:
        raise SystemExit(f"port {port} never listened")
EOF
echo "L1 fakes ready"
wait
